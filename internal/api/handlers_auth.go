package api

import (
	"errors"
	"net/http"
	"time"

	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/auth"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/config"
	"github.com/ClearNetSky/CNS-SOWA-SECURITY/internal/version"
)

func (s *Server) setSessionCookie(w http.ResponseWriter, r *http.Request, token string) {
	ttl := 720 * time.Hour
	if h := s.cfg.Snapshot().Auth.SessionTTL; h > 0 {
		ttl = time.Duration(h) * time.Hour
	}
	http.SetCookie(w, &http.Cookie{
		Name:     cookieName(r),
		Value:    token,
		Path:     "/",
		MaxAge:   int(ttl / time.Second),
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteStrictMode,
	})
}

func clearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: cookieName(r), Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: r.TLS != nil, SameSite: http.SameSiteStrictMode})
}

func (s *Server) authStatus(w http.ResponseWriter, r *http.Request) {
	token, _ := tokenFromRequest(r)
	_, authed := s.auth.Validate(token, clientIP(r))
	resp := map[string]interface{}{
		"configured":    s.auth.IsConfigured(),
		"authenticated": authed,
		"version":       version.Version,
	}
	if authed {
		resp["username"] = s.auth.Username()
	}
	ok(w, resp)
}

type credentials struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (s *Server) authSetup(w http.ResponseWriter, r *http.Request) {
	var req credentials
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if s.auth.IsConfigured() {
		writeErrorCode(w, http.StatusConflict, "already_configured", "the administrator account already exists")
		return
	}
	if !byLocalName(r) {
		writeErrorCode(w, http.StatusForbidden, "local_only", "open the web interface by its IP address for the first setup")
		return
	}
	switch err := s.auth.Setup(req.Username, req.Password); {
	case errors.Is(err, auth.ErrAlreadySetUp):
		writeErrorCode(w, http.StatusConflict, "already_configured", err.Error())
		return
	case err != nil:
		fail(w, accountError(err, "password"))
		return
	}
	token, err := s.auth.Login(req.Username, req.Password, clientIP(r), r.UserAgent())
	if err != nil {
		fail(w, err)
		return
	}
	s.setSessionCookie(w, r, token)
	ok(w, map[string]interface{}{"ok": true, "username": s.auth.Username()})
}

func (s *Server) authLogin(w http.ResponseWriter, r *http.Request) {
	var req credentials
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	token, err := s.auth.Login(req.Username, req.Password, clientIP(r), r.UserAgent())
	if err != nil {
		var locked *auth.LockedError
		switch {
		case errors.As(err, &locked):
			writeErrorCode(w, http.StatusTooManyRequests, "locked", err.Error())
		case errors.Is(err, auth.ErrBusy):
			writeErrorCode(w, http.StatusTooManyRequests, "busy", err.Error())
		case errors.Is(err, auth.ErrNotConfigured):
			writeErrorCode(w, http.StatusForbidden, "setup_required", err.Error())
		default:
			writeErrorCode(w, http.StatusUnauthorized, "invalid_login", err.Error())
		}
		return
	}
	s.setSessionCookie(w, r, token)
	ok(w, map[string]interface{}{"ok": true, "username": s.auth.Username()})
}

// accountError names the form field an error belongs to
func accountError(err error, field string) error {
	switch {
	case errors.Is(err, auth.ErrInvalidUsername):
		field = "username"
	case field == "current" && (errors.Is(err, auth.ErrWeakPassword) || errors.Is(err, auth.ErrLongPassword)):
		field = "new"
	}
	return &config.ValidationError{Field: field, Message: err.Error()}
}

func (s *Server) authLogout(w http.ResponseWriter, r *http.Request) {
	s.auth.Logout(requestToken(r))
	clearSessionCookie(w, r)
	ok(w, map[string]bool{"ok": true})
}

func (s *Server) authPassword(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Current string `json:"current"`
		New     string `json:"new"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := s.auth.ChangePassword(requestToken(r), req.Current, req.New); err != nil {
		fail(w, accountError(err, "current"))
		return
	}
	ok(w, map[string]bool{"ok": true})
}

func (s *Server) authUsername(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Password string `json:"password"`
		Username string `json:"username"`
	}
	if err := decode(r, &req); err != nil {
		fail(w, err)
		return
	}
	if err := s.auth.ChangeUsername(req.Password, req.Username); err != nil {
		fail(w, accountError(err, "password"))
		return
	}
	ok(w, map[string]interface{}{"ok": true, "username": s.auth.Username()})
}

func (s *Server) authSessions(w http.ResponseWriter, r *http.Request) {
	ok(w, s.auth.Sessions(requestToken(r)))
}

func (s *Server) authRevoke(w http.ResponseWriter, r *http.Request) {
	if r.URL.Query().Get("others") == "1" {
		n := s.auth.RevokeOthers(requestToken(r))
		ok(w, map[string]int{"revoked": n})
		return
	}
	id := r.URL.Query().Get("id")
	if id == "" || !s.auth.Revoke(id) {
		fail(w, notFound("session not found"))
		return
	}
	ok(w, map[string]bool{"ok": true})
}
