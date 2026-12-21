package acme

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	acmeserver "github.com/misiektoja/go-acme-server"
)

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
