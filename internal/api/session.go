package api

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"net/http"
	"sync"
	"time"
)

// Session is the minimal local single-operator session (P4-04 §7).
//
// There is no user database and no remote identity provider: this is a local
// single-operator tool. The session is a random bearer token delivered as an
// HttpOnly cookie, and every mutating request is additionally checked for a
// matching Origin. Access is bound to loopback by the server's listen address.
type Session struct {
	// ID is the session token (random, 256 bits).
	ID string
	// CreatedAt is when the session was issued.
	CreatedAt time.Time
	// ExpiresAt bounds the session lifetime.
	ExpiresAt time.Time
}

// SessionStore issues and validates sessions in memory.
//
// Thread safety: safe for concurrent use.
// Ownership: owns no goroutines; expired sessions are pruned on access.
type SessionStore struct {
	mu       sync.Mutex
	sessions map[string]Session
	ttl      time.Duration
	now      func() time.Time
}

// NewSessionStore builds a session store with a TTL.
func NewSessionStore(ttl time.Duration) *SessionStore {
	if ttl <= 0 {
		ttl = 12 * time.Hour
	}
	return &SessionStore{sessions: make(map[string]Session), ttl: ttl, now: time.Now}
}

// Issue creates a new session.
func (s *SessionStore) Issue() (Session, error) {
	buf := make([]byte, 32)
	if _, err := rand.Read(buf); err != nil {
		return Session{}, err
	}
	now := s.now()
	sess := Session{ID: hex.EncodeToString(buf), CreatedAt: now, ExpiresAt: now.Add(s.ttl)}
	s.mu.Lock()
	s.sessions[sess.ID] = sess
	s.mu.Unlock()
	return sess, nil
}

// Validate returns the session for a token, or false if unknown or expired.
func (s *SessionStore) Validate(token string) (Session, bool) {
	if token == "" {
		return Session{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	sess, ok := s.sessions[token]
	if !ok {
		return Session{}, false
	}
	if s.now().After(sess.ExpiresAt) {
		delete(s.sessions, token)
		return Session{}, false
	}
	return sess, true
}

// Revoke removes a session.
func (s *SessionStore) Revoke(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.sessions, token)
}

// CookieName is the session cookie name.
const CookieName = "agentx_session"

// ErrNoSession reports a request without a valid session.
var ErrNoSession = errors.New("api: no valid session")

// setSessionCookie writes the session cookie: HttpOnly, SameSite=Strict, and
// Secure when the request arrived over TLS.
func setSessionCookie(w http.ResponseWriter, r *http.Request, sess Session) {
	http.SetCookie(w, &http.Cookie{
		Name:     CookieName,
		Value:    sess.ID,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteStrictMode,
		Secure:   r.TLS != nil,
		Expires:  sess.ExpiresAt,
	})
}

// clearSessionCookie removes the cookie.
func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: CookieName, Value: "", Path: "/", HttpOnly: true,
		SameSite: http.SameSiteStrictMode, Secure: r.TLS != nil, MaxAge: -1,
	})
}

// sessionFromRequest returns the session token from the cookie or the
// X-Session-Token header (for non-browser clients like tests).
func sessionFromRequest(r *http.Request) string {
	if c, err := r.Cookie(CookieName); err == nil && c.Value != "" {
		return c.Value
	}
	return r.Header.Get("X-Session-Token")
}

// requireSession wraps a handler so it only runs with a valid session.
func (s *Server) requireSession(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := sessionFromRequest(r)
		sess, ok := s.deps.Sessions.Validate(token)
		if !ok {
			writeError(w, r, CodeUnauthorized, "authentication required")
			return
		}
		ctx := context.WithValue(r.Context(), ctxSession, sess)
		next(w, r.WithContext(ctx))
	}
}

// sessionFrom returns the session from the context.
func sessionFrom(ctx context.Context) (Session, bool) {
	s, ok := ctx.Value(ctxSession).(Session)
	return s, ok
}

// constantTimeEqual compares two tokens in constant time.
func constantTimeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}
