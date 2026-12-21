package acme

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"time"

	acmeserver "github.com/misiektoja/go-acme-server"
)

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
