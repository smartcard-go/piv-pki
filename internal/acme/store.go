package acme

import (
	"context"
	"crypto"
	"crypto/x509"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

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
// OrderStore
// ---------------------------------------------------------------------------

func (s *SQLiteStore) CreateOrder(ctx context.Context, order *acmeserver.Order, authzs []*acmeserver.Authorization, challenges []*acmeserver.Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if order.ID == "" || order.AccountID == "" {
		return errors.New("acme store: order needs an ID and account ID")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkNewOrder(order, authzs, challenges); err != nil {
		return err
	}
	var ops []kvOp
	var replacedCert *acmeserver.Certificate
	if order.Replaces != "" {
		cert, err := s.prepareReplacement(order)
		if err != nil {
			return err
		}
		b, err := json.Marshal(cert)
		if err != nil {
			return err
		}
		replacedCert = cert
		ops = append(ops, kvOp{kind: kindCert, id: cert.ID, data: b})
	}
	ordCopy := cloneOrder(order)
	ordCopy.Revision = 1
	ordData, err := json.Marshal(ordCopy)
	if err != nil {
		return err
	}
	ops = append(ops, kvOp{kind: kindOrder, id: ordCopy.ID, seq: s.nextSeq(), data: ordData})

	azCopies := make([]*acmeserver.Authorization, len(authzs))
	for i, a := range authzs {
		cp := cloneAuthorization(a)
		cp.Revision = 1
		b, err := json.Marshal(cp)
		if err != nil {
			return err
		}
		azCopies[i] = cp
		ops = append(ops, kvOp{kind: kindAuthz, id: cp.ID, seq: s.nextSeq(), data: b})
	}
	chCopies := make([]*acmeserver.Challenge, len(challenges))
	for i, c := range challenges {
		cp := cloneChallenge(c)
		cp.Revision = 1
		b, err := json.Marshal(cp)
		if err != nil {
			return err
		}
		chCopies[i] = cp
		ops = append(ops, kvOp{kind: kindChallenge, id: cp.ID, seq: s.nextSeq(), data: b})
	}
	if err := s.commit(ctx, ops); err != nil {
		return err
	}
	if replacedCert != nil {
		s.certificates[replacedCert.ID] = replacedCert
	}
	order.Revision = 1
	s.orders[ordCopy.ID] = ordCopy
	s.orderIDs[ordCopy.AccountID] = append(s.orderIDs[ordCopy.AccountID], ordCopy.ID)
	for i, cp := range azCopies {
		authzs[i].Revision = 1
		s.authzs[cp.ID] = cp
		k := authzIndexKey(cp)
		s.authzIndex[k] = append(s.authzIndex[k], cp.ID)
	}
	for i, cp := range chCopies {
		challenges[i].Revision = 1
		s.challenges[cp.ID] = cp
	}
	return nil
}

func (s *SQLiteStore) checkNewOrder(order *acmeserver.Order, authzs []*acmeserver.Authorization, challenges []*acmeserver.Challenge) error {
	if _, ok := s.orders[order.ID]; ok {
		return acmeserver.ErrConflict
	}
	for _, a := range authzs {
		if _, ok := s.authzs[a.ID]; ok || a.ID == "" {
			return acmeserver.ErrConflict
		}
	}
	for _, c := range challenges {
		if _, ok := s.challenges[c.ID]; ok || c.ID == "" {
			return acmeserver.ErrConflict
		}
	}
	return nil
}

func (s *SQLiteStore) prepareReplacement(order *acmeserver.Order) (*acmeserver.Certificate, error) {
	id, ok := s.certByRenewal[order.Replaces]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	cert := cloneCertificate(s.certificates[id])
	if prev, ok := s.orders[cert.ReplacedByOrderID]; ok && prev.StatusAt(order.CreatedAt) != acmeserver.OrderInvalid {
		return nil, acmeserver.ErrAlreadyReplaced
	}
	cert.ReplacedByOrderID = order.ID
	cert.Revision++
	return cert, nil
}

func (s *SQLiteStore) Order(ctx context.Context, id string) (*acmeserver.Order, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	o, ok := s.orders[id]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneOrder(o), nil
}

func (s *SQLiteStore) OrderIDs(ctx context.Context, accountID, after string, limit int) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if limit <= 0 {
		return nil, errors.New("acme store: limit must be positive")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	ids := s.orderIDs[accountID]
	start := 0
	if after != "" {
		pos := slices.Index(ids, after)
		if pos < 0 {
			return nil, acmeserver.ErrNotFound
		}
		start = pos + 1
	}
	end := min(start+limit, len(ids))
	return slices.Clone(ids[start:end]), nil
}

func (s *SQLiteStore) Authorization(ctx context.Context, id string) (*acmeserver.Authorization, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	a, ok := s.authzs[id]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneAuthorization(a), nil
}

func (s *SQLiteStore) UpdateAuthorization(ctx context.Context, authz *acmeserver.Authorization) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkAuthorization(authz); err != nil {
		return err
	}
	azCopy := cloneAuthorization(authz)
	azCopy.Revision++
	azData, err := json.Marshal(azCopy)
	if err != nil {
		return err
	}
	ops := []kvOp{{kind: kindAuthz, id: azCopy.ID, data: azData}}

	var invOrder *acmeserver.Order
	if azCopy.Status.Terminal() {
		if ord := s.orders[azCopy.OrderID]; ord != nil &&
			(ord.Status == acmeserver.OrderPending || ord.Status == acmeserver.OrderReady ||
				(ord.Status == acmeserver.OrderProcessing && ord.Issuance == nil)) {
			invOrder = cloneOrder(ord)
			invOrder.Status = acmeserver.OrderInvalid
			invOrder.Error = acmeserver.InvalidAuthorizationProblem()
			invOrder.Revision++
			ordData, err := json.Marshal(invOrder)
			if err != nil {
				return err
			}
			ops = append(ops, kvOp{kind: kindOrder, id: invOrder.ID, data: ordData})
		}
	}
	if err := s.commit(ctx, ops); err != nil {
		return err
	}
	authz.Revision = azCopy.Revision
	s.authzs[azCopy.ID] = azCopy
	if invOrder != nil {
		s.orders[invOrder.ID] = invOrder
	}
	return nil
}

func (s *SQLiteStore) AuthorizedFor(ctx context.Context, accountID string, identifiers []acmeserver.Identifier, now time.Time) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	acct, ok := s.accounts[accountID]
	if !ok || acct.Status != acmeserver.AccountValid || len(identifiers) == 0 {
		return false, nil
	}
	for _, identifier := range identifiers {
		valid := false
		for _, id := range s.authzIndex[authzKey{accountID: accountID, identifier: identifier}] {
			a := s.authzs[id]
			if a.Status == acmeserver.AuthorizationValid && !a.PreApproved && a.Expires.After(now) {
				valid = true
				break
			}
		}
		if !valid {
			return false, nil
		}
	}
	return true, nil
}

func (s *SQLiteStore) Challenge(ctx context.Context, id string) (*acmeserver.Challenge, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	c, ok := s.challenges[id]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	return cloneChallenge(c), nil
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

// ---------------------------------------------------------------------------
// WorkStore
// ---------------------------------------------------------------------------

func (s *SQLiteStore) AcceptChallenge(ctx context.Context, challenge *acmeserver.Challenge, task *acmeserver.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkChallenge(challenge); err != nil {
		return err
	}
	if err := s.checkNewTask(task); err != nil {
		return err
	}
	chCopy := cloneChallenge(challenge)
	chCopy.Revision++
	chData, err := json.Marshal(chCopy)
	if err != nil {
		return err
	}
	tCopy := cloneTask(task)
	tCopy.Fence = 0
	tCopy.Attempts = 0
	tCopy.LeaseUntil = time.Time{}
	tSeq := s.nextSeq()
	tData, err := json.Marshal(tCopy)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{
		{kind: kindChallenge, id: chCopy.ID, data: chData},
		{kind: kindTask, id: tCopy.ID, seq: tSeq, data: tData},
	}); err != nil {
		return err
	}
	challenge.Revision = chCopy.Revision
	task.Fence = 0
	task.Attempts = 0
	task.LeaseUntil = time.Time{}
	s.challenges[chCopy.ID] = chCopy
	s.tasks[tCopy.ID] = tCopy
	s.taskInsertion[tCopy.ID] = tSeq
	return nil
}

func (s *SQLiteStore) FinalizeOrder(ctx context.Context, order *acmeserver.Order, task *acmeserver.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := s.checkOrder(order); err != nil {
		return err
	}
	if err := s.checkNewTask(task); err != nil {
		return err
	}
	ordCopy := cloneOrder(order)
	ordCopy.Revision++
	ordData, err := json.Marshal(ordCopy)
	if err != nil {
		return err
	}
	tCopy := cloneTask(task)
	tCopy.Fence = 0
	tCopy.Attempts = 0
	tCopy.LeaseUntil = time.Time{}
	tSeq := s.nextSeq()
	tData, err := json.Marshal(tCopy)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{
		{kind: kindOrder, id: ordCopy.ID, data: ordData},
		{kind: kindTask, id: tCopy.ID, seq: tSeq, data: tData},
	}); err != nil {
		return err
	}
	order.Revision = ordCopy.Revision
	task.Fence = 0
	task.Attempts = 0
	task.LeaseUntil = time.Time{}
	s.orders[ordCopy.ID] = ordCopy
	s.tasks[tCopy.ID] = tCopy
	s.taskInsertion[tCopy.ID] = tSeq
	return nil
}

func (s *SQLiteStore) BeginIssuance(ctx context.Context, task *acmeserver.Task, order *acmeserver.Order, account *acmeserver.Account, authzs []*acmeserver.Authorization) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.checkTask(task); err != nil {
		return err
	}
	if err := s.checkOrder(order); err != nil {
		return err
	}
	storedAcct := s.accounts[account.ID]
	if storedAcct == nil || storedAcct.Revision != account.Revision || storedAcct.Status != acmeserver.AccountValid {
		return acmeserver.ErrRevisionMismatch
	}
	if order.Issuance == nil || s.orders[order.ID].Status != acmeserver.OrderProcessing ||
		s.orders[order.ID].Issuance != nil || len(authzs) != len(order.AuthorizationIDs) {
		return acmeserver.ErrRevisionMismatch
	}
	for i, a := range authzs {
		if err := s.checkAuthorization(a); err != nil {
			return err
		}
		if a.ID != order.AuthorizationIDs[i] || a.Status != acmeserver.AuthorizationValid ||
			!a.Expires.After(order.Issuance.AuthorizedAt) {
			return acmeserver.ErrRevisionMismatch
		}
	}
	ordCopy := cloneOrder(order)
	ordCopy.Revision++
	ordData, err := json.Marshal(ordCopy)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindOrder, id: ordCopy.ID, data: ordData}}); err != nil {
		return err
	}
	order.Revision = ordCopy.Revision
	s.orders[ordCopy.ID] = ordCopy
	return nil
}

func (s *SQLiteStore) ClaimTask(ctx context.Context, now, leaseUntil time.Time) (*acmeserver.Task, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *acmeserver.Task
	for _, t := range s.tasks {
		if t.RunAt.After(now) || (!t.LeaseUntil.IsZero() && t.LeaseUntil.After(now)) {
			continue
		}
		if best == nil || t.RunAt.Before(best.RunAt) ||
			(t.RunAt.Equal(best.RunAt) && s.taskInsertion[t.ID] < s.taskInsertion[best.ID]) {
			best = t
		}
	}
	if best == nil {
		return nil, acmeserver.ErrNotFound
	}
	cp := cloneTask(best)
	cp.LeaseUntil = leaseUntil
	cp.Fence++
	cp.Attempts++
	data, err := json.Marshal(cp)
	if err != nil {
		return nil, err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindTask, id: cp.ID, data: data}}); err != nil {
		return nil, err
	}
	s.tasks[cp.ID] = cp
	return cloneTask(cp), nil
}

func (s *SQLiteStore) RescheduleTask(ctx context.Context, task *acmeserver.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.checkTask(task)
	if err != nil {
		return err
	}
	cp := cloneTask(stored)
	cp.RunAt = task.RunAt
	cp.LeaseUntil = time.Time{}
	data, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindTask, id: cp.ID, data: data}}); err != nil {
		return err
	}
	s.tasks[cp.ID] = cp
	task.LeaseUntil = time.Time{}
	return nil
}

func (s *SQLiteStore) RetryValidation(ctx context.Context, task *acmeserver.Task, challenge *acmeserver.Challenge) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	stored, err := s.checkTask(task)
	if err != nil {
		return err
	}
	if err := s.checkChallenge(challenge); err != nil {
		return err
	}
	chCopy := cloneChallenge(challenge)
	chCopy.Revision++
	chData, err := json.Marshal(chCopy)
	if err != nil {
		return err
	}
	tCopy := cloneTask(stored)
	tCopy.RunAt = task.RunAt
	tCopy.LeaseUntil = time.Time{}
	tData, err := json.Marshal(tCopy)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{
		{kind: kindChallenge, id: chCopy.ID, data: chData},
		{kind: kindTask, id: tCopy.ID, data: tData},
	}); err != nil {
		return err
	}
	challenge.Revision = chCopy.Revision
	s.challenges[chCopy.ID] = chCopy
	s.tasks[tCopy.ID] = tCopy
	task.LeaseUntil = time.Time{}
	return nil
}

func (s *SQLiteStore) FinishTask(ctx context.Context, task *acmeserver.Task) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.checkTask(task); err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{{kind: kindTask, id: task.ID, delete: true}}); err != nil {
		return err
	}
	delete(s.tasks, task.ID)
	delete(s.taskInsertion, task.ID)
	return nil
}

func (s *SQLiteStore) CompleteValidation(ctx context.Context, task *acmeserver.Task, challenge *acmeserver.Challenge, authz *acmeserver.Authorization, order *acmeserver.Order) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.checkTask(task); err != nil {
		return err
	}
	if err := s.checkChallenge(challenge); err != nil {
		return err
	}
	if err := s.checkAuthorization(authz); err != nil {
		return err
	}
	if err := s.checkOrder(order); err != nil {
		return err
	}
	chCopy := cloneChallenge(challenge)
	chCopy.Revision++
	azCopy := cloneAuthorization(authz)
	azCopy.Revision++
	ordCopy := cloneOrder(order)
	ordCopy.Revision++

	chData, err := json.Marshal(chCopy)
	if err != nil {
		return err
	}
	azData, err := json.Marshal(azCopy)
	if err != nil {
		return err
	}
	ordData, err := json.Marshal(ordCopy)
	if err != nil {
		return err
	}
	if err := s.commit(ctx, []kvOp{
		{kind: kindChallenge, id: chCopy.ID, data: chData},
		{kind: kindAuthz, id: azCopy.ID, data: azData},
		{kind: kindOrder, id: ordCopy.ID, data: ordData},
		{kind: kindTask, id: task.ID, delete: true},
	}); err != nil {
		return err
	}
	challenge.Revision = chCopy.Revision
	authz.Revision = azCopy.Revision
	order.Revision = ordCopy.Revision
	s.challenges[chCopy.ID] = chCopy
	s.authzs[azCopy.ID] = azCopy
	s.orders[ordCopy.ID] = ordCopy
	delete(s.tasks, task.ID)
	delete(s.taskInsertion, task.ID)
	return nil
}

func (s *SQLiteStore) CompleteIssuance(ctx context.Context, task *acmeserver.Task, order *acmeserver.Order, cert *acmeserver.Certificate) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, err := s.checkTask(task); err != nil {
		return err
	}
	if err := s.checkOrder(order); err != nil {
		return err
	}
	var ops []kvOp
	var certCopy *acmeserver.Certificate
	if cert != nil {
		if cert.ID == "" {
			return errors.New("acme store: certificate needs an ID")
		}
		if _, ok := s.certificates[cert.ID]; ok {
			return acmeserver.ErrConflict
		}
		if cert.RenewalID != "" {
			if _, ok := s.certByRenewal[cert.RenewalID]; ok {
				return acmeserver.ErrConflict
			}
		}
		certCopy = cloneCertificate(cert)
		certCopy.Revision = 1
		b, err := json.Marshal(certCopy)
		if err != nil {
			return err
		}
		ops = append(ops, kvOp{kind: kindCert, id: certCopy.ID, seq: s.nextSeq(), data: b})
	}
	ordCopy := cloneOrder(order)
	ordCopy.Revision++
	ordData, err := json.Marshal(ordCopy)
	if err != nil {
		return err
	}
	ops = append(ops,
		kvOp{kind: kindOrder, id: ordCopy.ID, data: ordData},
		kvOp{kind: kindTask, id: task.ID, delete: true},
	)
	if err := s.commit(ctx, ops); err != nil {
		return err
	}
	if certCopy != nil {
		cert.Revision = 1
		s.certificates[certCopy.ID] = certCopy
		if certCopy.RenewalID != "" {
			s.certByRenewal[certCopy.RenewalID] = certCopy.ID
		}
	}
	order.Revision = ordCopy.Revision
	s.orders[ordCopy.ID] = ordCopy
	delete(s.tasks, task.ID)
	delete(s.taskInsertion, task.ID)
	return nil
}

func (s *SQLiteStore) PendingTasks(ctx context.Context, before time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, t := range s.tasks {
		if !t.RunAt.After(before) && (t.LeaseUntil.IsZero() || !t.LeaseUntil.After(before)) {
			n++
		}
	}
	return n, nil
}

func (s *SQLiteStore) LeasedTasks(ctx context.Context, now time.Time) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, t := range s.tasks {
		if t.LeaseUntil.After(now) {
			n++
		}
	}
	return n, nil
}

func (s *SQLiteStore) AccountValidations(ctx context.Context, accountID string) (int, error) {
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for _, t := range s.tasks {
		if t.Kind == acmeserver.TaskValidate && t.AccountID == accountID {
			n++
		}
	}
	return n, nil
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

func authzIndexKey(a *acmeserver.Authorization) authzKey {
	id := a.Identifier
	if a.Wildcard {
		id.Value = "*." + id.Value
	}
	return authzKey{accountID: a.AccountID, identifier: id}
}

func (s *SQLiteStore) checkOrder(order *acmeserver.Order) error {
	stored, ok := s.orders[order.ID]
	if !ok {
		return acmeserver.ErrNotFound
	}
	if stored.Revision != order.Revision {
		return acmeserver.ErrRevisionMismatch
	}
	return nil
}

func (s *SQLiteStore) checkAuthorization(authz *acmeserver.Authorization) error {
	stored, ok := s.authzs[authz.ID]
	if !ok {
		return acmeserver.ErrNotFound
	}
	if stored.Revision != authz.Revision {
		return acmeserver.ErrRevisionMismatch
	}
	return nil
}

func (s *SQLiteStore) checkChallenge(challenge *acmeserver.Challenge) error {
	stored, ok := s.challenges[challenge.ID]
	if !ok {
		return acmeserver.ErrNotFound
	}
	if stored.Revision != challenge.Revision {
		return acmeserver.ErrRevisionMismatch
	}
	return nil
}

func (s *SQLiteStore) checkNewTask(task *acmeserver.Task) error {
	if task.ID == "" {
		return errors.New("acme store: task needs an ID")
	}
	if _, ok := s.tasks[task.ID]; ok {
		return acmeserver.ErrConflict
	}
	return nil
}

func (s *SQLiteStore) checkTask(task *acmeserver.Task) (*acmeserver.Task, error) {
	stored, ok := s.tasks[task.ID]
	if !ok {
		return nil, acmeserver.ErrNotFound
	}
	if stored.Fence != task.Fence {
		return nil, acmeserver.ErrRevisionMismatch
	}
	return stored, nil
}

func cloneAccount(a *acmeserver.Account) *acmeserver.Account {
	c := *a
	c.Contact = slices.Clone(a.Contact)
	c.Key = clonePubKey(a.Key)
	return &c
}

func clonePubKey(k crypto.PublicKey) crypto.PublicKey {
	if k == nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(k)
	if err != nil {
		return k
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return k
	}
	return pub
}

func cloneOrder(o *acmeserver.Order) *acmeserver.Order {
	c := *o
	c.Identifiers = slices.Clone(o.Identifiers)
	c.AuthorizationIDs = slices.Clone(o.AuthorizationIDs)
	c.CSR = slices.Clone(o.CSR)
	c.Error = cloneProblem(o.Error)
	if o.Issuance != nil {
		st := *o.Issuance
		st.Validations = cloneValidations(st.Validations)
		c.Issuance = &st
	}
	if o.UnpublishedResult != nil {
		res := *o.UnpublishedResult
		res.Chain = cloneChain(res.Chain)
		res.Rejected = cloneProblem(res.Rejected)
		c.UnpublishedResult = &res
	}
	return &c
}

func cloneAuthorization(a *acmeserver.Authorization) *acmeserver.Authorization {
	c := *a
	c.ChallengeIDs = slices.Clone(a.ChallengeIDs)
	c.GrantNames = slices.Clone(a.GrantNames)
	return &c
}

func cloneChallenge(ch *acmeserver.Challenge) *acmeserver.Challenge {
	c := *ch
	c.Error = cloneProblem(ch.Error)
	return &c
}

func cloneCertificate(cert *acmeserver.Certificate) *acmeserver.Certificate {
	c := *cert
	c.Chain = cloneChain(cert.Chain)
	c.Validations = cloneValidations(cert.Validations)
	return &c
}

func cloneTask(t *acmeserver.Task) *acmeserver.Task {
	c := *t
	return &c
}

func cloneProblem(p *acmeserver.Problem) *acmeserver.Problem {
	if p == nil {
		return nil
	}
	c := *p
	if p.Identifier != nil {
		id := *p.Identifier
		c.Identifier = &id
	}
	if len(p.Subproblems) > 0 {
		c.Subproblems = make([]*acmeserver.Problem, len(p.Subproblems))
		for i, sp := range p.Subproblems {
			c.Subproblems[i] = cloneProblem(sp)
		}
	}
	return &c
}

func cloneChain(chain [][]byte) [][]byte {
	if chain == nil {
		return nil
	}
	out := make([][]byte, len(chain))
	for i, der := range chain {
		out[i] = slices.Clone(der)
	}
	return out
}

func cloneValidations(v []acmeserver.Validation) []acmeserver.Validation {
	out := slices.Clone(v)
	for i := range out {
		out[i].Names = slices.Clone(out[i].Names)
	}
	return out
}
