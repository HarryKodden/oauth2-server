package handlers

import (
	"crypto/rand"
	"encoding/base64"
	"net/http"
	"sync"
	"time"
)

const browserLoginCookieName = "oauth2_login_session"

// browserLoginSession is an OP-side browser SSO session (cookie-backed).
type browserLoginSession struct {
	ID        string
	UserID    string
	Username  string
	AuthTime  time.Time
	ExpiresAt time.Time
}

type browserLoginStore struct {
	mu   sync.RWMutex
	byID map[string]*browserLoginSession
}

func newBrowserLoginStore() *browserLoginStore {
	return &browserLoginStore{byID: make(map[string]*browserLoginSession)}
}

func (s *browserLoginStore) put(sess *browserLoginSession) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.byID[sess.ID] = sess
}

func (s *browserLoginStore) get(id string) *browserLoginSession {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess := s.byID[id]
	if sess == nil {
		return nil
	}
	if time.Now().After(sess.ExpiresAt) {
		return nil
	}
	return sess
}

func (s *browserLoginStore) delete(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.byID, id)
}

func newBrowserLoginSessionID() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func (h *AuthorizeHandler) readBrowserLoginSession(r *http.Request) *browserLoginSession {
	if h.browserLogins == nil {
		return nil
	}
	c, err := r.Cookie(browserLoginCookieName)
	if err != nil || c.Value == "" {
		return nil
	}
	sess := h.browserLogins.get(c.Value)
	if sess == nil {
		return nil
	}
	return sess
}

func (h *AuthorizeHandler) writeBrowserLoginSession(w http.ResponseWriter, userID, username string, authTime time.Time) *browserLoginSession {
	if h.browserLogins == nil {
		h.browserLogins = newBrowserLoginStore()
	}
	id, err := newBrowserLoginSessionID()
	if err != nil {
		h.Log.Errorf("❌ Failed to create login session id: %v", err)
		return nil
	}
	if authTime.IsZero() {
		authTime = time.Now().UTC()
	}
	sess := &browserLoginSession{
		ID:        id,
		UserID:    userID,
		Username:  username,
		AuthTime:  authTime,
		ExpiresAt: time.Now().UTC().Add(8 * time.Hour),
	}
	h.browserLogins.put(sess)
	http.SetCookie(w, &http.Cookie{
		Name:     browserLoginCookieName,
		Value:    id,
		Path:     "/",
		HttpOnly: true,
		SameSite: http.SameSiteLaxMode,
		// Local conformance AS is http:// — Secure would drop the cookie in HtmlUnit.
		Secure: false,
		MaxAge: int((8 * time.Hour).Seconds()),
	})
	return sess
}
