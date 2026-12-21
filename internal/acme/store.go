package acme

import (
	"context"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"sync"

	acmeserver "github.com/misiektoja/go-acme-server"
)

const (
	kindAccount   = "account"
	kindOrder     = "order"
	kindAuthz     = "authz"
	kindChallenge = "challenge"
	kindCert      = "cert"
	kindTask      = "task"
)

type authzKey struct {
	accountID  string
	identifier acmeserver.Identifier
}

// SQLiteStore implements acmeserver.Store backed by SQLite (acme_store_kv)
// with an in-memory index loaded at startup and write-through SQLite
// transactions on every mutation.
type SQLiteStore struct {
	db             *sql.DB
	mu             sync.RWMutex
	accounts       map[string]*acmeserver.Account
	accountByKey   map[string]string
	accountByClaim map[string]string
	orders         map[string]*acmeserver.Order
	orderIDs       map[string][]string
	authzs         map[string]*acmeserver.Authorization
	authzIndex     map[authzKey][]string
	challenges     map[string]*acmeserver.Challenge
	certificates   map[string]*acmeserver.Certificate
	certByRenewal  map[string]string
	tasks          map[string]*acmeserver.Task
	taskInsertion  map[string]int64
	seq            int64
}

// NewSQLiteStore opens and hydrates a durable acmeserver.Store from sqldb.
func NewSQLiteStore(ctx context.Context, sqldb *sql.DB) (*SQLiteStore, error) {
	s := &SQLiteStore{
		db:             sqldb,
		accounts:       make(map[string]*acmeserver.Account),
		accountByKey:   make(map[string]string),
		accountByClaim: make(map[string]string),
		orders:         make(map[string]*acmeserver.Order),
		orderIDs:       make(map[string][]string),
		authzs:         make(map[string]*acmeserver.Authorization),
		authzIndex:     make(map[authzKey][]string),
		challenges:     make(map[string]*acmeserver.Challenge),
		certificates:   make(map[string]*acmeserver.Certificate),
		certByRenewal:  make(map[string]string),
		tasks:          make(map[string]*acmeserver.Task),
		taskInsertion:  make(map[string]int64),
	}
	if err := s.hydrate(ctx); err != nil {
		return nil, err
	}
	return s, nil
}

type storedAccount struct {
	Account acmeserver.Account `json:"account"`
	KeySPKI []byte             `json:"key_spki,omitempty"`
}

func marshalAccount(a *acmeserver.Account) ([]byte, error) {
	cp := *a
	cp.Key = nil
	var spki []byte
	if a.Key != nil {
		var err error
		spki, err = x509.MarshalPKIXPublicKey(a.Key)
		if err != nil {
			return nil, fmt.Errorf("acme store: marshal account key: %w", err)
		}
	}
	return json.Marshal(storedAccount{Account: cp, KeySPKI: spki})
}

func unmarshalAccount(data []byte) (*acmeserver.Account, error) {
	var sa storedAccount
	if err := json.Unmarshal(data, &sa); err != nil {
		return nil, err
	}
	if len(sa.KeySPKI) > 0 {
		pub, err := x509.ParsePKIXPublicKey(sa.KeySPKI)
		if err != nil {
			return nil, fmt.Errorf("acme store: parse account key: %w", err)
		}
		sa.Account.Key = pub
	}
	return &sa.Account, nil
}

func (s *SQLiteStore) hydrate(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `SELECT kind, id, seq, data FROM acme_store_kv ORDER BY seq ASC, id ASC`)
	if err != nil {
		return fmt.Errorf("acme store: hydrate: %w", err)
	}
	defer func() { _ = rows.Close() }()

	for rows.Next() {
		var kind, id string
		var seq int64
		var data []byte
		if err := rows.Scan(&kind, &id, &seq, &data); err != nil {
			return err
		}
		if seq > s.seq {
			s.seq = seq
		}
		if err := s.loadRow(kind, id, seq, data); err != nil {
			return err
		}
	}
	return rows.Err()
}

func (s *SQLiteStore) loadRow(kind, id string, seq int64, data []byte) error {
	switch kind {
	case kindAccount:
		a, err := unmarshalAccount(data)
		if err != nil {
			return err
		}
		s.accounts[a.ID] = a
		s.accountByKey[a.KeyThumbprint] = a.ID
		if a.ExternalAccountClaim != "" {
			s.accountByClaim[a.ExternalAccountClaim] = a.ID
		}
	case kindOrder:
		var o acmeserver.Order
		if err := json.Unmarshal(data, &o); err != nil {
			return err
		}
		s.orders[o.ID] = &o
		s.orderIDs[o.AccountID] = append(s.orderIDs[o.AccountID], o.ID)
	case kindAuthz:
		var a acmeserver.Authorization
		if err := json.Unmarshal(data, &a); err != nil {
			return err
		}
		s.authzs[a.ID] = &a
		k := authzIndexKey(&a)
		s.authzIndex[k] = append(s.authzIndex[k], a.ID)
	case kindChallenge:
		var c acmeserver.Challenge
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		s.challenges[c.ID] = &c
	case kindCert:
		var c acmeserver.Certificate
		if err := json.Unmarshal(data, &c); err != nil {
			return err
		}
		s.certificates[c.ID] = &c
		if c.RenewalID != "" {
			s.certByRenewal[c.RenewalID] = c.ID
		}
	case kindTask:
		var t acmeserver.Task
		if err := json.Unmarshal(data, &t); err != nil {
			return err
		}
		s.tasks[id] = &t
		s.taskInsertion[id] = seq
	}
	return nil
}

type kvOp struct {
	kind   string
	id     string
	seq    int64
	data   []byte
	delete bool
}

func (s *SQLiteStore) commit(ctx context.Context, ops []kvOp) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	for i := range ops {
		op := &ops[i]
		if op.delete {
			if _, err := tx.ExecContext(ctx, `DELETE FROM acme_store_kv WHERE kind = ? AND id = ?`, op.kind, op.id); err != nil {
				return err
			}
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO acme_store_kv(kind, id, seq, data) VALUES(?, ?, ?, ?)
			 ON CONFLICT(kind, id) DO UPDATE SET data = excluded.data`,
			op.kind, op.id, op.seq, op.data,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *SQLiteStore) nextSeq() int64 {
	s.seq++
	return s.seq
}

// ---------------------------------------------------------------------------
// AccountStore
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateAccount(ctx context.Context, account *acmeserver.Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if account.ID == "" || account.KeyThumbprint == "" {
		return errors.New("acme store: account needs an ID and a key thumbprint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[account.ID]; ok {
		return acmeserver.ErrConflict
	}
	if _, ok := s.accountByKey[account.KeyThumbprint]; ok {
		return acmeserver.ErrConflict
	}
	if account.ExternalAccountClaim != "" {
		if _, ok := s.accountByClaim[account.ExternalAccountClaim]; ok {
			return acmeserver.ErrConflict
		}
	}
	cp := cloneAccount(account)
	cp.Revision = 1
	data, err := marshalAccount(cp)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindAccount, id: cp.ID, seq: s.nextSeq(), data: data}}); err != nil {
		return err
	}
	account.Revision = 1
	s.accounts[cp.ID] = cp
	s.accountByKey[cp.KeyThumbprint] = cp.ID
	if cp.ExternalAccountClaim != "" {
		s.accountByClaim[cp.ExternalAccountClaim] = cp.ID
	}
	return nil
}

func (s *SQLiteStore) Account(ctx context.Context, id string) (*acmeserver.Account, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.accounts[id]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneAccount(a), nil
}

func (s *SQLiteStore) AccountByKey(ctx context.Context, thumbprint string) (*acmeserver.Account, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.accountByKey[thumbprint]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneAccount(s.accounts[id]), nil
}

func (s *SQLiteStore) UpdateAccount(ctx context.Context, account *acmeserver.Account) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if account.KeyThumbprint == "" {
		return errors.New("acme store: account needs a key thumbprint")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.accounts[account.ID]
	if !ok {
		return acmeserver.ErrNotFound
	}
	if stored.Revision != account.Revision {
		return acmeserver.ErrRevisionMismatch
	}
	if account.KeyThumbprint != stored.KeyThumbprint {
		if owner, exists := s.accountByKey[account.KeyThumbprint]; exists && owner != account.ID {
			return acmeserver.ErrConflict
		}
	}
	if account.ExternalAccountClaim != stored.ExternalAccountClaim && account.ExternalAccountClaim != "" {
		if owner, exists := s.accountByClaim[account.ExternalAccountClaim]; exists && owner != account.ID {
			return acmeserver.ErrConflict
		}
	}
	cp := cloneAccount(account)
	cp.Revision++
	data, err := marshalAccount(cp)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindAccount, id: cp.ID, data: data}}); err != nil {
		return err
	}
	delete(s.accountByKey, stored.KeyThumbprint)
	s.accountByKey[cp.KeyThumbprint] = cp.ID
	delete(s.accountByClaim, stored.ExternalAccountClaim)
	if cp.ExternalAccountClaim != "" {
		s.accountByClaim[cp.ExternalAccountClaim] = cp.ID
	}
	account.Revision = cp.Revision
	s.accounts[cp.ID] = cp
	return nil
}

// ---------------------------------------------------------------------------
// CertificateStore
// ---------------------------------------------------------------------------

func (s *SQLiteStore) Certificate(ctx context.Context, id string) (*acmeserver.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.certificates[id]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneCertificate(c), nil
}

func (s *SQLiteStore) CertificateByRenewalID(ctx context.Context, renewalID string) (*acmeserver.Certificate, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	id, ok := s.certByRenewal[renewalID]
	if !ok || renewalID == "" {
		return nil, acmeserver.ErrNotFound
	}
	return cloneCertificate(s.certificates[id]), nil
}

func (s *SQLiteStore) UpdateCertificate(ctx context.Context, cert *acmeserver.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, ok := s.certificates[cert.ID]
	if !ok {
		return acmeserver.ErrNotFound
	}
	if stored.Revision != cert.Revision {
		return acmeserver.ErrRevisionMismatch
	}
	cp := cloneCertificate(cert)
	cp.Revision++
	data, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindCert, id: cp.ID, data: data}}); err != nil {
		return err
	}
	cert.Revision = cp.Revision
	s.certificates[cp.ID] = cp
	return nil
}
