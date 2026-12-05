package app

import (
	"bytes"
	"encoding/base64"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/razzie-cloud/access-gateway/internal/logging"
	"github.com/razzie-cloud/access-gateway/internal/web"
	"github.com/skip2/go-qrcode"
)

var templates = template.Must(template.ParseFS(web.Assets, "templates.html"))

type viewData struct {
	web.Language
	UsersMessage      string
	UsersError        string
	HeaderFragment    bool
	LandingOrigin     string
	LoginDestination  string
	GatewayOrigin     string
	Failure           *errorPage
	NeedsRegistration bool
	Invite            bool
	NewUser           bool
	LoginOnce         bool
	User              *User
	Users             []User
	Error             string
	Message           string
	Link              string
	QR                template.URL
	Expires           time.Time
	AdminUsers        []adminUser
	Sessions          []sessionView
	Devices           []deviceView
	DevicesFilter     *activityUserFilter
	SessionsFilter    *activityUserFilter
	ActivityQuery     string
}

type adminUser struct {
	User
	UUID string
}

// This endpoint renders controls only; the bridge retains the token in the
// surrounding form without submitting it in HTMX mode requests.
func (s *Server) handleRegistrationOptions(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, r, http.MethodGet)
		return
	}
	mode := r.URL.Query().Get("mode")
	if mode != "enroll" && mode != "login" {
		s.writeError(w, r, http.StatusBadRequest, "Invalid registration action")
		return
	}
	s.render(w, r, http.StatusOK, "enrollment-options", viewData{LoginOnce: mode == "login"})
}

func (s *Server) render(w http.ResponseWriter, r *http.Request, status int, name string, data viewData) {
	data.Language = requestLanguage(r)
	if s.cfg.HomeOrigin != "" {
		data.LoginDestination = strings.TrimRight(s.cfg.HomeOrigin, "/") + "/"
	}
	data.GatewayOrigin = strings.TrimRight(s.cfg.Origin, "/")
	data.HeaderFragment = name == "state"
	if data.LandingOrigin == "" {
		data.LandingOrigin = s.cfg.LandingOrigin
	}
	if data.LandingOrigin == "" {
		data.LandingOrigin = "https://razzie.cloud"
	}
	if data.User != nil && s.cfg.HomeOrigin != "" {
		data.LandingOrigin = s.cfg.HomeOrigin
	}
	data.LandingOrigin = strings.TrimRight(data.LandingOrigin, "/")
	var buf bytes.Buffer
	if err := templates.ExecuteTemplate(&buf, name, data); err != nil {
		logging.Fields(r.Context(), "template", name)
		logging.Fail(r.Context(), slog.LevelError, "render_template", err)
		s.writeError(w, r, 500, "Unable to render page")
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Referrer-Policy", "same-origin")
	if data.Invite {
		w.Header().Set("Referrer-Policy", "no-referrer")
	}
	setLanguageHeader(w, data.Language)
	w.WriteHeader(status)
	_, _ = w.Write(buf.Bytes())
}

func (s *Server) state(r *http.Request) (viewData, error) {
	var data viewData
	n, err := s.countUsers(r.Context())
	if err != nil {
		return data, err
	}
	data.NeedsRegistration = n == 0
	user, err := s.currentUser(r)
	if errors.Is(err, http.ErrNoCookie) {
		return data, nil
	}
	if err != nil {
		return data, err
	}
	data.User = &user
	// Only activity scope parameters belong in the initial fragment request.
	query := make(url.Values)
	for _, name := range []string{"devices_user", "sessions_user"} {
		if value := r.FormValue(name); value != "" {
			query.Set(name, value)
		}
	}
	data.ActivityQuery = query.Encode()
	if user.IsAdmin {
		data.Users, err = s.listUsers(r.Context())
		if err != nil {
			return data, err
		}
	}
	return data, nil
}

func (s *Server) handleAdmin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, r, http.MethodGet)
		return
	}
	user, err := s.currentUser(r)
	if err != nil {
		if errors.Is(err, errSessionStore) {
			logging.Fail(r.Context(), slog.LevelError, "redis", err)
			s.writeError(w, r, 503, "Session storage unavailable")
			return
		}
		s.writeError(w, r, 401, "Sign in first")
		return
	}
	if !user.IsAdmin {
		s.writeError(w, r, 403, "Administrator access required")
		return
	}
	s.renderActivity(w, r, user, "")
}

func (s *Server) handlePage(w http.ResponseWriter, r *http.Request) {
	if r.URL.Path != "/" && r.URL.Path != "/register" {
		s.writeError(w, r, http.StatusNotFound, "Page not found")
		return
	}
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, r, http.MethodGet)
		return
	}
	data := viewData{Invite: r.URL.Path == "/register"}
	if !data.Invite {
		var err error
		data, err = s.state(r)
		if err != nil {
			s.writeError(w, r, 500, "Unable to load account")
			return
		}
	}
	data.LandingOrigin = s.cfg.LandingOrigin
	s.render(w, r, 200, "page", data)
}

func (s *Server) handleState(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		s.methodNotAllowed(w, r, http.MethodGet)
		return
	}
	data, err := s.state(r)
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "Unable to load account")
		return
	}
	s.render(w, r, 200, "state", data)
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, r, http.MethodPost)
		return
	}
	user, err := s.currentUser(r)
	if err != nil {
		if errors.Is(err, errSessionStore) {
			logging.Fail(r.Context(), slog.LevelError, "redis", err)
			s.writeError(w, r, 503, "Session storage unavailable")
			return
		}
		s.writeError(w, r, 401, "Sign in first")
		return
	}
	if !user.IsAdmin {
		s.writeError(w, r, 403, "Administrator access required")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, 400, "Invalid form")
		return
	}
	username := strings.TrimSpace(r.FormValue("username"))
	if !validUsername(username) {
		s.writeError(w, r, 400, usernameValidationMessage)
		return
	}
	id := uuid.New()
	_, err = s.db.ExecContext(r.Context(), `INSERT INTO users(id,username,is_admin,created_at) VALUES($1,$2,FALSE,$3)`, id[:], username, time.Now().Unix())
	if err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			s.writeError(w, r, 409, "That username already exists")
		} else {
			logging.Fail(r.Context(), slog.LevelError, "application", err)
			s.writeError(w, r, 500, "Unable to create user")
		}
		return
	}
	logging.For(r.Context()).Info("User created", "event", "user.created", "actor_user_id", userID(user.ID), "target_user_id", id.String())
	// Refresh the account selector so the administrator can immediately issue a link.
	data, err := s.state(r)
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "User created, but unable to refresh accounts. Reload the page.")
		return
	}
	data.Message = "User created. Choose them under Device registration links to generate their first link."
	w.Header().Set("HX-Retarget", "#content")
	s.render(w, r, 200, "state", data)
}

func (s *Server) handleCreateLink(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, r, http.MethodPost)
		return
	}
	actor, err := s.currentUser(r)
	if err != nil {
		if errors.Is(err, errSessionStore) {
			logging.Fail(r.Context(), slog.LevelError, "redis", err)
			s.writeError(w, r, 503, "Session storage unavailable")
			return
		}
		s.writeError(w, r, 401, "Sign in first")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, 400, "Invalid form")
		return
	}
	minutes, err := strconv.Atoi(r.FormValue("minutes"))
	if err != nil {
		s.writeError(w, r, 400, "Enter expiration in whole minutes")
		return
	}
	lifetime, err := linkLifetime(minutes)
	if err != nil {
		s.writeError(w, r, 400, err.Error())
		return
	}
	target := strings.TrimSpace(r.FormValue("username"))
	// An explicit empty selection is the admin's new-user option. Omitting
	// username keeps the existing self-enrollment API and regular-user form.
	newUser := actor.IsAdmin && r.PostForm.Has("username") && target == ""
	if target == "" {
		target = actor.Username
	}
	if canonicalUsername(target) != canonicalUsername(actor.Username) && !actor.IsAdmin {
		s.writeError(w, r, 403, "You can only register your own devices")
		return
	}
	var user User
	if !newUser {
		user, err = s.getUserByUsername(r.Context(), target)
		if err != nil {
			s.writeError(w, r, 404, "User not found")
			return
		}
		if user.Disabled {
			s.writeError(w, r, 409, "Enable this user before issuing a registration link")
			return
		}
	}
	token, err := randomToken()
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "Unable to generate link")
		return
	}
	link := strings.TrimRight(s.cfg.Origin, "/") + "/register?token=" + url.QueryEscape(token)
	png, err := qrcode.Encode(link, qrcode.Medium, 320)
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "Unable to generate QR code")
		return
	}
	expires := time.Now().Add(lifetime)
	_, err = s.db.ExecContext(r.Context(), `INSERT INTO registration_links(token_hash,user_id,expires_at,created_at) VALUES($1,$2,$3,$4)`, hashToken(token), user.ID, expires.Unix(), time.Now().Unix())
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "Unable to save registration link")
		return
	}
	logging.For(r.Context()).Info("Registration link issued", "event", "registration_link.issued", "actor_user_id", userID(actor.ID), "target_user_id", userID(user.ID), "new_user", newUser, "expires_at", expires.UTC())
	// QR bytes come from our encoder, never from user-supplied HTML or URLs.
	s.render(w, r, 200, "link", viewData{User: &user, NewUser: newUser, Link: link, QR: template.URL("data:image/png;base64," + base64.StdEncoding.EncodeToString(png)), Expires: expires})
}

func (s *Server) handleUILogout(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		s.methodNotAllowed(w, r, http.MethodPost)
		return
	}
	if cookie, err := r.Cookie("auth"); err == nil {
		if err := s.sessions.DeleteAuth(r.Context(), cookie.Value); err != nil {
			logging.Fail(r.Context(), slog.LevelError, "application", err)
			s.writeError(w, r, 503, "Unable to sign out; try again")
			return
		}
		if cookie.Value != "" {
			logging.For(r.Context()).Info("Logout completed", "event", "logout.completed")
		}
	}
	s.setCookie(w, "auth", "", -1)
	s.handleStateAfterLogout(w, r)
}

func (s *Server) handleStateAfterLogout(w http.ResponseWriter, r *http.Request) {
	n, err := s.countUsers(r.Context())
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "application", err)
		s.writeError(w, r, 500, "Unable to load account")
		return
	}
	s.render(w, r, 200, "state", viewData{NeedsRegistration: n == 0})
}
