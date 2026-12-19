package acme

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"time"
	"uuid"

	"github.com/smartcard-go/piv-pki/internal/ca"
	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

// Options configures the embedded RFC 8555 ACME server.
type Options struct {
	RequireEAB     bool      // require External Account Binding on newAccount
	AllowedDomains []string  // optional domain suffixes (e.g. "home.arpa"); empty = any
	ValidityDays   int       // default 90
	Validator      Validator // default &NetValidator{}
}

// Server implements an RFC 8555 ACME HTTP handler mounted under /acme/.
type Server struct {
	ca     *ca.Engine
	q      sqlcgen.Querier
	opts   Options
	val    Validator
	nonces *nonceStore
	mux    *http.ServeMux
}

// NewHandler constructs an http.Handler serving RFC 8555 endpoints under /acme/.
func NewHandler(engine *ca.Engine, opts Options) http.Handler {
	val := opts.Validator
	if val == nil {
		val = &NetValidator{}
	}
	if opts.ValidityDays <= 0 {
		opts.ValidityDays = 90
	}
	s := &Server{
		ca:     engine,
		q:      engine.Queries(),
		opts:   opts,
		val:    val,
		nonces: newNonceStore(),
		mux:    http.NewServeMux(),
	}
	s.mux.HandleFunc("/acme/directory", s.handleDirectory)
	s.mux.HandleFunc("/acme/new-nonce", s.handleNewNonce)
	s.mux.HandleFunc("/acme/new-account", s.handleNewAccount)
	s.mux.HandleFunc("/acme/acct/", s.handleAccount)
	s.mux.HandleFunc("/acme/new-order", s.handleNewOrder)
	s.mux.HandleFunc("/acme/order/", s.handleOrder)
	s.mux.HandleFunc("/acme/authz/", s.handleAuthz)
	s.mux.HandleFunc("/acme/chall/", s.handleChallenge)
	s.mux.HandleFunc("/acme/cert/", s.handleCert)
	s.mux.HandleFunc("/acme/revoke-cert", s.handleRevokeCert)
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	s.mux.ServeHTTP(w, r)
}

func baseURL(r *http.Request) string {
	scheme := "http"
	if r.TLS != nil || strings.EqualFold(r.Header.Get("X-Forwarded-Proto"), "https") {
		scheme = "https"
	}
	return scheme + "://" + r.Host
}

func fullURL(r *http.Request) string {
	return baseURL(r) + r.URL.RequestURI()
}

type problem struct {
	Type   string `json:"type"`
	Detail string `json:"detail"`
	Status int    `json:"status"`
}

func (s *Server) writeProblem(w http.ResponseWriter, status int, errType, detail string) {
	w.Header().Set("Replay-Nonce", s.nonces.issue())
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	if b, err := json.Marshal(problem{
		Type:   "urn:ietf:params:acme:error:" + errType,
		Detail: detail,
		Status: status,
	}); err == nil {
		_, _ = w.Write(b)
	}
}

func (s *Server) writeJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	w.Header().Set("Replay-Nonce", s.nonces.issue())
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(b)
}

func (s *Server) handleDirectory(w http.ResponseWriter, r *http.Request) {
	base := baseURL(r)
	dir := map[string]any{
		"newNonce":   base + "/acme/new-nonce",
		"newAccount": base + "/acme/new-account",
		"newOrder":   base + "/acme/new-order",
		"revokeCert": base + "/acme/revoke-cert",
		"meta": map[string]any{
			"externalAccountRequired": s.opts.RequireEAB,
		},
	}
	b, err := json.Marshal(dir)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write(b)
}

func (s *Server) handleNewNonce(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Replay-Nonce", s.nonces.issue())
	if r.Method == http.MethodHead {
		w.WriteHeader(http.StatusOK)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type verifiedReq struct {
	hdr        jwsHeader
	payload    []byte
	account    *sqlcgen.AcmeAccount
	pub        crypto.PublicKey
	thumbprint string
}

func (s *Server) parseJWS(w http.ResponseWriter, r *http.Request, allowJWK bool) (*verifiedReq, bool) {
	if r.Method != http.MethodPost {
		s.writeProblem(w, http.StatusMethodNotAllowed, "malformed", "POST required")
		return nil, false
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "failed to read request body")
		return nil, false
	}
	var msg jwsMessage
	if err := json.Unmarshal(body, &msg); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid JWS JSON")
		return nil, false
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(msg.Protected)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid protected header")
		return nil, false
	}
	var hdr jwsHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid protected JSON")
		return nil, false
	}
	if !s.nonces.consume(hdr.Nonce) {
		s.writeProblem(w, http.StatusBadRequest, "badNonce", "invalid or expired replay nonce")
		return nil, false
	}
	if hdr.URL != fullURL(r) {
		s.writeProblem(w, http.StatusUnauthorized, "unauthorized", "JWS url does not match request URL")
		return nil, false
	}
	payload, err := base64.RawURLEncoding.DecodeString(msg.Payload)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid base64url payload")
		return nil, false
	}

	out := &verifiedReq{hdr: hdr, payload: payload}
	switch {
	case len(hdr.JWK) > 0 && allowJWK:
		pub, thumb, err := parseJWK(hdr.JWK)
		if err != nil {
			s.writeProblem(w, http.StatusBadRequest, "badPublicKey", err.Error())
			return nil, false
		}
		if err := verifyJWSSignature(hdr.Alg, msg.Protected, msg.Payload, msg.Signature, pub); err != nil {
			s.writeProblem(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return nil, false
		}
		out.pub = pub
		out.thumbprint = thumb
	case hdr.KID != "":
		prefix := baseURL(r) + "/acme/acct/"
		if !strings.HasPrefix(hdr.KID, prefix) {
			s.writeProblem(w, http.StatusUnauthorized, "accountDoesNotExist", "unknown account kid")
			return nil, false
		}
		acctID := strings.TrimPrefix(hdr.KID, prefix)
		acct, err := s.q.GetACMEAccount(r.Context(), acctID)
		if err != nil || acct.Status != "valid" {
			s.writeProblem(w, http.StatusUnauthorized, "accountDoesNotExist", "account not found or inactive")
			return nil, false
		}
		pub, thumb, err := parseJWK(json.RawMessage(acct.JwkJson))
		if err != nil {
			s.writeProblem(w, http.StatusInternalServerError, "serverInternal", "corrupt account key")
			return nil, false
		}
		if err := verifyJWSSignature(hdr.Alg, msg.Protected, msg.Payload, msg.Signature, pub); err != nil {
			s.writeProblem(w, http.StatusUnauthorized, "unauthorized", err.Error())
			return nil, false
		}
		out.account = &acct
		out.pub = pub
		out.thumbprint = thumb
	default:
		s.writeProblem(w, http.StatusBadRequest, "malformed", "JWS must include jwk or kid")
		return nil, false
	}
	return out, true
}

func (s *Server) handleNewAccount(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, true)
	if !ok {
		return
	}
	if len(req.hdr.JWK) == 0 {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "newAccount requires jwk in protected header")
		return
	}
	var body struct {
		Contact                []string        `json:"contact"`
		TermsOfServiceAgreed   bool            `json:"termsOfServiceAgreed"`
		OnlyReturnExisting     bool            `json:"onlyReturnExisting"`
		ExternalAccountBinding json.RawMessage `json:"externalAccountBinding"`
	}
	if len(req.payload) > 0 {
		if err := json.Unmarshal(req.payload, &body); err != nil {
			s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid newAccount payload")
			return
		}
	}

	base := baseURL(r)
	if existing, err := s.q.GetACMEAccountByThumbprint(r.Context(), req.thumbprint); err == nil {
		w.Header().Set("Location", base+"/acme/acct/"+existing.ID)
		s.writeJSON(w, http.StatusOK, accountResponse(&existing, base))
		return
	}
	if body.OnlyReturnExisting {
		s.writeProblem(w, http.StatusBadRequest, "accountDoesNotExist", "account does not exist")
		return
	}

	var eabKID string
	if s.opts.RequireEAB || len(body.ExternalAccountBinding) > 0 {
		if len(body.ExternalAccountBinding) == 0 {
			s.writeProblem(w, http.StatusForbidden, "externalAccountRequired", "externalAccountBinding is required")
			return
		}
		kid, err := verifyEAB(r.Context(), body.ExternalAccountBinding, fullURL(r), req.hdr.JWK, func(ctx context.Context, kid string) ([]byte, error) {
			row, err := s.q.GetACMEEABKey(ctx, kid)
			if err != nil || row.UsedAt.Valid || row.RevokedAt.Valid {
				return nil, errors.New("unknown, used, or revoked EAB kid")
			}
			return base64.RawURLEncoding.DecodeString(row.HmacKeyB64)
		})
		if err != nil {
			s.writeProblem(w, http.StatusForbidden, "unauthorized", err.Error())
			return
		}
		n, err := s.q.MarkACMEEABKeyUsed(r.Context(), sqlcgen.MarkACMEEABKeyUsedParams{
			UsedAt: sql.NullString{String: time.Now().UTC().Format(time.RFC3339), Valid: true},
			Kid:    kid,
		})
		if err != nil || n == 0 {
			s.writeProblem(w, http.StatusForbidden, "unauthorized", "EAB key already used")
			return
		}
		eabKID = kid
	}

	contactsJSON, err := json.Marshal(body.Contact)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", err.Error())
		return
	}
	acct := sqlcgen.AcmeAccount{
		ID:            uuid.NewV4().String(),
		JwkThumbprint: req.thumbprint,
		JwkJson:       string(req.hdr.JWK),
		ContactJson:   string(contactsJSON),
		EabKid:        eabKID,
		Status:        "valid",
		CreatedAt:     time.Now().UTC().Format(time.RFC3339),
	}
	if err := s.q.InsertACMEAccount(r.Context(), sqlcgen.InsertACMEAccountParams(acct)); err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	w.Header().Set("Location", base+"/acme/acct/"+acct.ID)
	s.writeJSON(w, http.StatusCreated, accountResponse(&acct, base))
}

func accountResponse(a *sqlcgen.AcmeAccount, base string) map[string]any {
	var contacts []string
	_ = json.Unmarshal([]byte(a.ContactJson), &contacts)
	return map[string]any{
		"status":  a.Status,
		"contact": contacts,
		"orders":  base + "/acme/acct/" + a.ID + "/orders",
	}
}

func (s *Server) handleAccount(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	acctID := strings.TrimPrefix(r.URL.Path, "/acme/acct/")
	if req.account.ID != acctID {
		s.writeProblem(w, http.StatusForbidden, "unauthorized", "account mismatch")
		return
	}
	if len(req.payload) > 0 {
		var upd struct {
			Status string `json:"status"`
		}
		if err := json.Unmarshal(req.payload, &upd); err == nil && upd.Status == "deactivated" {
			_ = s.q.UpdateACMEAccountStatus(r.Context(), sqlcgen.UpdateACMEAccountStatusParams{
				Status: "deactivated",
				ID:     req.account.ID,
			})
			req.account.Status = "deactivated"
		}
	}
	s.writeJSON(w, http.StatusOK, accountResponse(req.account, baseURL(r)))
}

type acmeIdentifier struct {
	Type  string `json:"type"`
	Value string `json:"value"`
}

type acmeChallenge struct {
	Type      string `json:"type"`
	URL       string `json:"url"`
	Token     string `json:"token"`
	Status    string `json:"status"`
	Validated string `json:"validated,omitempty"`
}

func (s *Server) identifierAllowed(id acmeIdentifier) error {
	switch id.Type {
	case "dns":
		name := strings.ToLower(strings.TrimSpace(id.Value))
		if name == "" {
			return errors.New("empty dns identifier")
		}
		if len(s.opts.AllowedDomains) == 0 {
			return nil
		}
		bare := strings.TrimPrefix(name, "*.")
		for _, suffix := range s.opts.AllowedDomains {
			sf := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(suffix), "*."))
			if sf != "" && (bare == sf || strings.HasSuffix(bare, "."+sf)) {
				return nil
			}
		}
		return fmt.Errorf("domain %q is not in allowed ACME domains", id.Value)
	case "ip":
		if net.ParseIP(id.Value) == nil {
			return fmt.Errorf("invalid IP identifier %q", id.Value)
		}
		if len(s.opts.AllowedDomains) > 0 {
			return errors.New("IP identifiers not allowed when domain allowlist is configured")
		}
		return nil
	default:
		return fmt.Errorf("unsupported identifier type %q", id.Type)
	}
}

func (s *Server) handleNewOrder(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	var body struct {
		Identifiers []acmeIdentifier `json:"identifiers"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || len(body.Identifiers) == 0 {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "identifiers required")
		return
	}
	for _, id := range body.Identifiers {
		if err := s.identifierAllowed(id); err != nil {
			s.writeProblem(w, http.StatusForbidden, "rejectedIdentifier", err.Error())
			return
		}
	}

	now := time.Now().UTC()
	exp := now.Add(24 * time.Hour).Format(time.RFC3339)
	orderID := uuid.NewV4().String()
	base := baseURL(r)

	authzIDs := make([]string, 0, len(body.Identifiers))
	for _, id := range body.Identifiers {
		authzID := uuid.NewV4().String()
		challs := buildChallenges(base, authzID, id)
		chJSON, err := json.Marshal(challs)
		if err != nil {
			s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		if err := s.q.InsertACMEAuthorization(r.Context(), sqlcgen.InsertACMEAuthorizationParams{
			ID:              authzID,
			AccountID:       req.account.ID,
			OrderID:         orderID,
			IdentifierType:  id.Type,
			IdentifierValue: id.Value,
			Status:          "pending",
			ChallengesJson:  string(chJSON),
			ExpiresAt:       exp,
			CreatedAt:       now.Format(time.RFC3339),
		}); err != nil {
			s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		authzIDs = append(authzIDs, authzID)
	}

	idJSON, err := json.Marshal(body.Identifiers)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	azJSON, err := json.Marshal(authzIDs)
	if err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	order := sqlcgen.AcmeOrder{
		ID:              orderID,
		AccountID:       req.account.ID,
		Status:          "pending",
		IdentifiersJson: string(idJSON),
		AuthzIdsJson:    string(azJSON),
		ExpiresAt:       exp,
		CreatedAt:       now.Format(time.RFC3339),
	}
	if err := s.q.InsertACMEOrder(r.Context(), sqlcgen.InsertACMEOrderParams{
		ID:              order.ID,
		AccountID:       order.AccountID,
		Status:          order.Status,
		IdentifiersJson: order.IdentifiersJson,
		AuthzIdsJson:    order.AuthzIdsJson,
		CertSerial:      "",
		ExpiresAt:       order.ExpiresAt,
		CreatedAt:       order.CreatedAt,
	}); err != nil {
		s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
		return
	}
	w.Header().Set("Location", base+"/acme/order/"+order.ID)
	s.writeJSON(w, http.StatusCreated, orderResponse(&order, base))
}

func buildChallenges(base, authzID string, id acmeIdentifier) []acmeChallenge {
	randTok := func() string {
		var b [24]byte
		_, _ = rand.Read(b[:])
		return base64.RawURLEncoding.EncodeToString(b[:])
	}
	var challs []acmeChallenge
	isWildcard := id.Type == "dns" && strings.HasPrefix(id.Value, "*.")
	if !isWildcard {
		challs = append(challs,
			acmeChallenge{Type: "http-01", URL: base + "/acme/chall/" + authzID + "/http-01", Token: randTok(), Status: "pending"},
			acmeChallenge{Type: "tls-alpn-01", URL: base + "/acme/chall/" + authzID + "/tls-alpn-01", Token: randTok(), Status: "pending"},
		)
	}
	if id.Type == "dns" {
		challs = append(challs, acmeChallenge{
			Type: "dns-01", URL: base + "/acme/chall/" + authzID + "/dns-01", Token: randTok(), Status: "pending",
		})
	}
	return challs
}

func orderResponse(o *sqlcgen.AcmeOrder, base string) map[string]any {
	var ids []acmeIdentifier
	var azIDs []string
	_ = json.Unmarshal([]byte(o.IdentifiersJson), &ids)
	_ = json.Unmarshal([]byte(o.AuthzIdsJson), &azIDs)
	authzURLs := make([]string, 0, len(azIDs))
	for _, id := range azIDs {
		authzURLs = append(authzURLs, base+"/acme/authz/"+id)
	}
	resp := map[string]any{
		"status":         o.Status,
		"expires":        o.ExpiresAt,
		"identifiers":    ids,
		"authorizations": authzURLs,
		"finalize":       base + "/acme/order/" + o.ID + "/finalize",
	}
	if o.CertSerial != "" {
		resp["certificate"] = base + "/acme/cert/" + o.CertSerial
	}
	return resp
}

func (s *Server) handleOrder(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/acme/order/")
	if id, isFinalize := strings.CutSuffix(path, "/finalize"); isFinalize {
		s.handleFinalize(w, r, id)
		return
	}
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	order, err := s.q.GetACMEOrder(r.Context(), path)
	if err != nil || order.AccountID != req.account.ID {
		s.writeProblem(w, http.StatusNotFound, "malformed", "order not found")
		return
	}
	s.writeJSON(w, http.StatusOK, orderResponse(&order, baseURL(r)))
}

func (s *Server) handleAuthz(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	authzID := strings.TrimPrefix(r.URL.Path, "/acme/authz/")
	az, err := s.q.GetACMEAuthorization(r.Context(), authzID)
	if err != nil || az.AccountID != req.account.ID {
		s.writeProblem(w, http.StatusNotFound, "malformed", "authorization not found")
		return
	}
	var challs []acmeChallenge
	_ = json.Unmarshal([]byte(az.ChallengesJson), &challs)
	s.writeJSON(w, http.StatusOK, map[string]any{
		"identifier": acmeIdentifier{Type: az.IdentifierType, Value: az.IdentifierValue},
		"status":     az.Status,
		"expires":    az.ExpiresAt,
		"challenges": challs,
	})
}

func (s *Server) handleChallenge(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	rest := strings.TrimPrefix(r.URL.Path, "/acme/chall/")
	authzID, challType, found := strings.Cut(rest, "/")
	if !found {
		s.writeProblem(w, http.StatusNotFound, "malformed", "invalid challenge path")
		return
	}
	az, err := s.q.GetACMEAuthorization(r.Context(), authzID)
	if err != nil || az.AccountID != req.account.ID {
		s.writeProblem(w, http.StatusNotFound, "malformed", "authorization not found")
		return
	}
	var challs []acmeChallenge
	_ = json.Unmarshal([]byte(az.ChallengesJson), &challs)
	idx := slices.IndexFunc(challs, func(c acmeChallenge) bool { return c.Type == challType })
	if idx < 0 {
		s.writeProblem(w, http.StatusNotFound, "malformed", "challenge not found")
		return
	}
	if len(req.payload) > 0 && challs[idx].Status == "pending" {
		if err := s.runChallengeValidation(r.Context(), &az, &challs[idx], req.thumbprint); err != nil {
			challs[idx].Status = "invalid"
			az.Status = "invalid"
			if chJSON, mErr := json.Marshal(challs); mErr == nil {
				_ = s.q.UpdateACMEAuthorization(r.Context(), sqlcgen.UpdateACMEAuthorizationParams{
					Status: az.Status, ChallengesJson: string(chJSON), ID: az.ID,
				})
			}
			s.writeProblem(w, http.StatusForbidden, "incorrectResponse", err.Error())
			return
		}
		challs[idx].Status = "valid"
		challs[idx].Validated = time.Now().UTC().Format(time.RFC3339)
		az.Status = "valid"
		chJSON, err := json.Marshal(challs)
		if err != nil {
			s.writeProblem(w, http.StatusInternalServerError, "serverInternal", err.Error())
			return
		}
		_ = s.q.UpdateACMEAuthorization(r.Context(), sqlcgen.UpdateACMEAuthorizationParams{
			Status: az.Status, ChallengesJson: string(chJSON), ID: az.ID,
		})
		s.refreshOrderStatus(r.Context(), az.OrderID)
	}
	w.Header().Set("Link", `<`+baseURL(r)+`/acme/authz/`+az.ID+`>;rel="up"`)
	s.writeJSON(w, http.StatusOK, challs[idx])
}

func (s *Server) runChallengeValidation(ctx context.Context, az *sqlcgen.AcmeAuthorization, ch *acmeChallenge, thumbprint string) error {
	keyAuth := ch.Token + "." + thumbprint
	switch ch.Type {
	case "http-01":
		return s.val.ValidateHTTP01(ctx, az.IdentifierValue, ch.Token, keyAuth)
	case "tls-alpn-01":
		return s.val.ValidateTLSALPN01(ctx, az.IdentifierValue, keyAuth)
	case "dns-01":
		return s.val.ValidateDNS01(ctx, az.IdentifierValue, keyAuth)
	default:
		return fmt.Errorf("unsupported challenge type %q", ch.Type)
	}
}

func (s *Server) refreshOrderStatus(ctx context.Context, orderID string) {
	order, err := s.q.GetACMEOrder(ctx, orderID)
	if err != nil || order.Status != "pending" {
		return
	}
	var azIDs []string
	_ = json.Unmarshal([]byte(order.AuthzIdsJson), &azIDs)
	for _, id := range azIDs {
		az, err := s.q.GetACMEAuthorization(ctx, id)
		if err != nil || az.Status != "valid" {
			return
		}
	}
	_ = s.q.UpdateACMEOrderStatus(ctx, sqlcgen.UpdateACMEOrderStatusParams{
		Status:     "ready",
		CertSerial: order.CertSerial,
		ID:         order.ID,
	})
}

func (s *Server) handleFinalize(w http.ResponseWriter, r *http.Request, orderID string) {
	req, ok := s.parseJWS(w, r, false)
	if !ok {
		return
	}
	order, err := s.q.GetACMEOrder(r.Context(), orderID)
	if err != nil || order.AccountID != req.account.ID {
		s.writeProblem(w, http.StatusNotFound, "malformed", "order not found")
		return
	}
	if order.Status != "ready" {
		s.writeProblem(w, http.StatusForbidden, "orderNotReady", "order is not ready for finalization")
		return
	}
	var body struct {
		CSR string `json:"csr"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || body.CSR == "" {
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "missing csr")
		return
	}
	csrDER, err := base64.RawURLEncoding.DecodeString(body.CSR)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "badCSR", "invalid base64url csr")
		return
	}

	var ids []acmeIdentifier
	_ = json.Unmarshal([]byte(order.IdentifiersJson), &ids)
	var dnsNames []string
	var ipAddrs []net.IP
	for _, id := range ids {
		if id.Type == "dns" {
			dnsNames = append(dnsNames, id.Value)
		} else if ip := net.ParseIP(id.Value); ip != nil {
			ipAddrs = append(ipAddrs, ip)
		}
	}

	_, serial, err := s.ca.IssueACMECert(r.Context(), csrDER, dnsNames, ipAddrs, s.opts.ValidityDays, "acme:"+req.account.ID[:8])
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "badCSR", err.Error())
		return
	}
	order.Status = "valid"
	order.CertSerial = serial
	_ = s.q.UpdateACMEOrderStatus(r.Context(), sqlcgen.UpdateACMEOrderStatusParams{
		Status:     "valid",
		CertSerial: serial,
		ID:         order.ID,
	})
	base := baseURL(r)
	w.Header().Set("Location", base+"/acme/order/"+order.ID)
	s.writeJSON(w, http.StatusOK, orderResponse(&order, base))
}

func (s *Server) handleCert(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.parseJWS(w, r, false); !ok {
		return
	}
	serial := strings.TrimPrefix(r.URL.Path, "/acme/cert/")
	chain, err := s.ca.GetACMECertChain(r.Context(), serial)
	if err != nil {
		s.writeProblem(w, http.StatusNotFound, "malformed", "certificate not found")
		return
	}
	w.Header().Set("Replay-Nonce", s.nonces.issue())
	w.Header().Set("Content-Type", "application/pem-certificate-chain")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(chain) //nolint:gosec // PEM certificate chain with X-Content-Type-Options: nosniff
}

func (s *Server) handleRevokeCert(w http.ResponseWriter, r *http.Request) {
	req, ok := s.parseJWS(w, r, true)
	if !ok {
		return
	}
	var body struct {
		Certificate string `json:"certificate"`
		Reason      int32  `json:"reason"`
	}
	if err := json.Unmarshal(req.payload, &body); err != nil || body.Certificate == "" {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "missing certificate")
		return
	}
	certDER, err := base64.RawURLEncoding.DecodeString(body.Certificate)
	if err != nil {
		s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid base64url certificate")
		return
	}
	// If signed with JWK instead of account KID, verify JWK matches the cert's public key.
	if req.account == nil {
		cert, err := x509.ParseCertificate(certDER)
		if err != nil {
			s.writeProblem(w, http.StatusBadRequest, "malformed", "invalid certificate DER")
			return
		}
		eq, ok := cert.PublicKey.(interface{ Equal(x crypto.PublicKey) bool })
		if !ok || !eq.Equal(req.pub) {
			s.writeProblem(w, http.StatusUnauthorized, "unauthorized", "JWK does not match certificate public key")
			return
		}
	}
	actor := "acme:cert-key"
	if req.account != nil {
		actor = "acme:" + req.account.ID[:8]
	}
	if err := s.ca.RevokeCertificateByDER(r.Context(), certDER, body.Reason, actor); err != nil {
		s.writeProblem(w, http.StatusBadRequest, "alreadyRevoked", err.Error())
		return
	}
	w.Header().Set("Replay-Nonce", s.nonces.issue())
	w.WriteHeader(http.StatusOK)
}
