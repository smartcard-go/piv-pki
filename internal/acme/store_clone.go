package acme

import (
	"crypto"
	"crypto/x509"
	"errors"
	"slices"

	acmeserver "github.com/misiektoja/go-acme-server"
)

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
