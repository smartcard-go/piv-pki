package auth

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/smartcard-go/piv-pki/internal/db/sqlcgen"
)

const (
	webauthnTxTTL      = 5 * time.Minute
	webauthnMaxPending = 512
)

// WebAuthnConfig configures FIDO2 / Passkey login and credential management.
type WebAuthnConfig struct {
	RPDisplayName string
	RPID          string   // optional; derived from request Host if empty
	RPOrigins     []string // optional; derived from request scheme+Host if empty
	OnAudit       func(ctx context.Context, actor, action, targetID, detail string)
}

type webauthnSession struct {
	data      *webauthn.SessionData
	name      string
	subject   string
	expiresAt time.Time
}

type webauthnAdminUser struct {
	creds []webauthn.Credential
}

func (*webauthnAdminUser) WebAuthnID() []byte                           { return []byte("piv-pki-admin") }
func (*webauthnAdminUser) WebAuthnName() string                         { return "admin" }
func (*webauthnAdminUser) WebAuthnDisplayName() string                  { return "piv-pki Administrator" }
func (u *webauthnAdminUser) WebAuthnCredentials() []webauthn.Credential { return u.creds }

// WebAuthnHandler serves /auth/webauthn/* endpoints for registering and
// signing in with FIDO2 security keys and passkeys.
type WebAuthnHandler struct {
	q       sqlcgen.Querier
	auth    Authenticator
	cfg     WebAuthnConfig
	handler http.Handler
	mu      sync.Mutex
	pending map[string]webauthnSession
}

// NewWebAuthnHandler constructs a WebAuthnHandler backed by SQLite queries.
func NewWebAuthnHandler(q sqlcgen.Querier, authMgr Authenticator, cfg WebAuthnConfig) *WebAuthnHandler {
	if strings.TrimSpace(cfg.RPDisplayName) == "" {
		cfg.RPDisplayName = "piv-pki"
	}
	mux := http.NewServeMux()
	h := &WebAuthnHandler{
		q:       q,
		auth:    authMgr,
		cfg:     cfg,
		pending: make(map[string]webauthnSession),
	}
	mux.HandleFunc("POST /auth/webauthn/register/begin", h.handleRegisterBegin)
	mux.HandleFunc("POST /auth/webauthn/register/finish", h.handleRegisterFinish)
	mux.HandleFunc("POST /auth/webauthn/login/begin", h.handleLoginBegin)
	mux.HandleFunc("POST /auth/webauthn/login/finish", h.handleLoginFinish)
	mux.HandleFunc("GET /auth/webauthn/credentials", h.handleListCredentials)
	mux.HandleFunc("DELETE /auth/webauthn/credentials/{id}", h.handleDeleteCredential)
	h.handler = http.NewCrossOriginProtection().Handler(mux)
	return h
}

// ServeHTTP dispatches /auth/webauthn/* requests with CSRF and no-store headers.
func (h *WebAuthnHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	h.handler.ServeHTTP(w, r)
}

// HasCredentials reports whether at least one passkey is registered.
func (h *WebAuthnHandler) HasCredentials(ctx context.Context) bool {
	n, err := h.q.CountWebAuthnCredentials(ctx)
	return err == nil && n > 0
}

func (h *WebAuthnHandler) forRequest(r *http.Request) (*webauthn.WebAuthn, error) {
	rpID := strings.TrimSpace(h.cfg.RPID)
	if rpID == "" {
		host := r.Host
		if stripped, _, err := net.SplitHostPort(host); err == nil {
			host = stripped
		}
		rpID = strings.Trim(host, "[]")
	}
	origins := h.cfg.RPOrigins
	if len(origins) == 0 {
		scheme := "http"
		if isRequestSecure(r) {
			scheme = "https"
		}
		origins = []string{scheme + "://" + r.Host}
	}
	return webauthn.New(&webauthn.Config{
		RPDisplayName: h.cfg.RPDisplayName,
		RPID:          rpID,
		RPOrigins:     origins,
	})
}

func (h *WebAuthnHandler) loadUser(ctx context.Context) (*webauthnAdminUser, map[string]sqlcgen.WebauthnCredential, error) {
	rows, err := h.q.ListWebAuthnCredentials(ctx)
	if err != nil {
		return nil, nil, err
	}
	creds := make([]webauthn.Credential, 0, len(rows))
	byID := make(map[string]sqlcgen.WebauthnCredential, len(rows))
	for _, row := range rows {
		var c webauthn.Credential
		if err := json.Unmarshal([]byte(row.CredentialJson), &c); err != nil {
			continue
		}
		creds = append(creds, c)
		byID[row.ID] = row
	}
	return &webauthnAdminUser{creds: creds}, byID, nil
}

func (h *WebAuthnHandler) handleRegisterBegin(w http.ResponseWriter, r *http.Request) {
	subj, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok || role != RoleAdmin {
		writeJSONError(w, http.StatusUnauthorized, "admin authentication required")
		return
	}
	var req struct {
		Name string `json:"name"`
	}
	_ = json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req)
	name := strings.TrimSpace(req.Name)
	if name == "" {
		name = "Security Key"
	}

	wa, err := h.forRequest(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, _, err := h.loadUser(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	excl := make([]protocol.CredentialDescriptor, 0, len(user.creds))
	for i := range user.creds {
		excl = append(excl, user.creds[i].Descriptor())
	}
	opts, sess, err := wa.BeginRegistration(user, webauthn.WithExclusions(excl))
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sid, err := h.saveSession(webauthnSession{
		data:      sess,
		name:      name,
		subject:   subj,
		expiresAt: time.Now().Add(webauthnTxTTL),
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create webauthn session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sid,
		"options":    opts,
	})
}

func (h *WebAuthnHandler) handleRegisterFinish(w http.ResponseWriter, r *http.Request) {
	subj, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok || role != RoleAdmin {
		writeJSONError(w, http.StatusUnauthorized, "admin authentication required")
		return
	}
	sess, ok := h.popSession(r.URL.Query().Get("session_id"))
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "registration session expired or invalid")
		return
	}
	wa, err := h.forRequest(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, _, err := h.loadUser(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := wa.FinishRegistration(user, *sess.data, r)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "webauthn verification failed: "+err.Error())
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	credJSON, err := json.Marshal(cred)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to serialize credential")
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if err := h.q.InsertWebAuthnCredential(r.Context(), sqlcgen.InsertWebAuthnCredentialParams{
		ID:             credID,
		Name:           sess.name,
		Subject:        subj,
		CredentialJson: string(credJSON),
		CreatedAt:      now,
	}); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to store credential")
		return
	}
	if h.cfg.OnAudit != nil {
		h.cfg.OnAudit(r.Context(), subj, "auth.webauthn_register", credID, sess.name)
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"id":         credID,
		"name":       sess.name,
		"created_at": now,
	})
}

func (h *WebAuthnHandler) handleLoginBegin(w http.ResponseWriter, r *http.Request) {
	user, _, err := h.loadUser(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if len(user.creds) == 0 {
		writeJSONError(w, http.StatusBadRequest, "no passkeys registered")
		return
	}
	wa, err := h.forRequest(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	opts, sess, err := wa.BeginLogin(user)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sid, err := h.saveSession(webauthnSession{
		data:      sess,
		expiresAt: time.Now().Add(webauthnTxTTL),
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create webauthn session")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"session_id": sid,
		"options":    opts,
	})
}

func (h *WebAuthnHandler) handleLoginFinish(w http.ResponseWriter, r *http.Request) {
	sess, ok := h.popSession(r.URL.Query().Get("session_id"))
	if !ok {
		writeJSONError(w, http.StatusBadRequest, "login session expired or invalid")
		return
	}
	wa, err := h.forRequest(r)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	user, byID, err := h.loadUser(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	cred, err := wa.FinishLogin(user, *sess.data, r)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, "passkey verification failed: "+err.Error())
		return
	}
	credID := base64.RawURLEncoding.EncodeToString(cred.ID)
	now := time.Now().UTC().Format(time.RFC3339)
	if b, mErr := json.Marshal(cred); mErr == nil {
		_ = h.q.UpdateWebAuthnCredential(r.Context(), sqlcgen.UpdateWebAuthnCredentialParams{
			CredentialJson: string(b),
			LastUsedAt:     sql.NullString{String: now, Valid: true},
			ID:             credID,
		})
	}
	label := credID
	if row, found := byID[credID]; found && row.Name != "" {
		label = row.Name
	}
	subject := "passkey:" + label
	tok, err := h.auth.CreateSessionWithRole(r.Context(), subject, RoleAdmin)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "failed to create session")
		return
	}
	w.Header().Add("Set-Cookie", SessionCookieHeader(tok, isRequestSecure(r), int(sessionTTL.Seconds())))
	if h.cfg.OnAudit != nil {
		h.cfg.OnAudit(r.Context(), subject, "auth.login_webauthn", credID, label)
	}
	writeJSON(w, http.StatusOK, map[string]string{"subject": subject})
}

type webauthnCredView struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Subject    string `json:"subject"`
	CreatedAt  string `json:"created_at"`
	LastUsedAt string `json:"last_used_at"`
}

func (h *WebAuthnHandler) handleListCredentials(w http.ResponseWriter, r *http.Request) {
	_, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok || role != RoleAdmin {
		writeJSONError(w, http.StatusUnauthorized, "admin authentication required")
		return
	}
	rows, err := h.q.ListWebAuthnCredentials(r.Context())
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	out := make([]webauthnCredView, 0, len(rows))
	for _, row := range rows {
		out = append(out, webauthnCredView{
			ID:         row.ID,
			Name:       row.Name,
			Subject:    row.Subject,
			CreatedAt:  row.CreatedAt,
			LastUsedAt: row.LastUsedAt.String,
		})
	}
	writeJSON(w, http.StatusOK, map[string]any{"credentials": out})
}

func (h *WebAuthnHandler) handleDeleteCredential(w http.ResponseWriter, r *http.Request) {
	subj, role, ok := h.auth.AuthenticateWithRole(r.Context(), r)
	if !ok || role != RoleAdmin {
		writeJSONError(w, http.StatusUnauthorized, "admin authentication required")
		return
	}
	id := r.PathValue("id")
	if id == "" {
		writeJSONError(w, http.StatusBadRequest, "credential id required")
		return
	}
	if err := h.q.DeleteWebAuthnCredential(r.Context(), id); err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if h.cfg.OnAudit != nil {
		h.cfg.OnAudit(r.Context(), subj, "auth.webauthn_delete", id, "")
	}
	writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
}

func (h *WebAuthnHandler) saveSession(s webauthnSession) (string, error) {
	id, err := randomToken(24)
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	if len(h.pending) >= webauthnMaxPending {
		for k, v := range h.pending {
			if now.After(v.expiresAt) {
				delete(h.pending, k)
			}
		}
		if len(h.pending) >= webauthnMaxPending {
			return "", errors.New("too many pending webauthn sessions")
		}
	}
	h.pending[id] = s
	return id, nil
}

func (h *WebAuthnHandler) popSession(id string) (webauthnSession, bool) {
	if id == "" {
		return webauthnSession{}, false
	}
	h.mu.Lock()
	s, ok := h.pending[id]
	delete(h.pending, id)
	h.mu.Unlock()
	if !ok || time.Now().After(s.expiresAt) {
		return webauthnSession{}, false
	}
	return s, true
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v) //nolint:errchkjson // best-effort JSON HTTP response
}

func writeJSONError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// ErrWebAuthnNotConfigured is returned when no credentials are available.
var ErrWebAuthnNotConfigured = errors.New("no passkeys registered")
