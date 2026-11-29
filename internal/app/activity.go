package app

import (
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"github.com/google/uuid"
	"github.com/razzie-cloud/access-gateway/internal/logging"
	"github.com/razzie-cloud/access-gateway/internal/web"
)

var errActivityUserFilter = errors.New("invalid activity user filter")

type activityUserOption struct {
	Value, Label string
}

type activityUserFilter struct {
	web.Language
	Panel, Value, Label string
	Options             []activityUserOption
	username            string // Empty only for the explicit all-users selection.
}

func newActivityUserFilter(locale web.Language, panel, value string, actor User, users []adminUser) (*activityUserFilter, error) {
	if value == "" {
		id, err := uuid.FromBytes(actor.ID)
		if err != nil {
			return nil, err
		}
		value = id.String()
	}
	filter := &activityUserFilter{Language: locale, Panel: panel, Value: value, Options: []activityUserOption{{Value: "all", Label: locale.T("All users")}}}
	for _, user := range users {
		label := user.Username
		if user.Username == actor.Username {
			label = locale.T("%s (you)", label)
		}
		filter.Options = append(filter.Options, activityUserOption{Value: user.UUID, Label: label})
		if user.UUID == value {
			filter.Label, filter.username = label, user.Username
		}
	}
	if value == "all" {
		filter.Label = filter.Options[0].Label
	}
	if filter.Label == "" {
		return nil, errActivityUserFilter
	}
	return filter, nil
}

func (f *activityUserFilter) includes(username string) bool {
	return f == nil || f.Value == "all" || f.username == username
}

func (s *Server) activityActor(w http.ResponseWriter, r *http.Request, method string) (User, bool) {
	if r.Method != method {
		s.methodNotAllowed(w, r, method)
		return User{}, false
	}
	actor, err := s.currentUser(r)
	if err != nil {
		if errors.Is(err, errSessionStore) {
			logging.Fail(r.Context(), slog.LevelError, "redis", err)
			s.writeError(w, r, 503, "Session storage unavailable")
		} else {
			s.writeError(w, r, 401, "Sign in first")
		}
		return User{}, false
	}
	return actor, true
}

func (s *Server) handleActivity(w http.ResponseWriter, r *http.Request) {
	if actor, ok := s.activityActor(w, r, http.MethodGet); ok {
		s.renderActivity(w, r, actor, "")
	}
}

func (s *Server) activity(r *http.Request, actor User) (viewData, error) {
	data := viewData{User: &actor}
	locale := requestLanguage(r)
	if actor.IsAdmin {
		users, err := s.listUsers(r.Context())
		if err != nil {
			return data, err
		}
		for _, user := range users {
			id, err := uuid.FromBytes(user.ID)
			if err != nil {
				return data, err
			}
			data.AdminUsers = append(data.AdminUsers, adminUser{User: user, UUID: id.String()})
		}
		data.DevicesFilter, err = newActivityUserFilter(locale, "devices", r.FormValue("devices_user"), actor, data.AdminUsers)
		if err != nil {
			return data, err
		}
		data.SessionsFilter, err = newActivityUserFilter(locale, "sessions", r.FormValue("sessions_user"), actor, data.AdminUsers)
		if err != nil {
			return data, err
		}
	}
	devices, err := s.listDevices(r.Context(), actor)
	if err != nil {
		return data, err
	}
	sessions, err := s.sessions.ListSessions(r.Context())
	if err != nil {
		return data, err
	}
	cookie, _ := r.Cookie("auth") // activityActor has already authenticated it.
	currentID := hashToken(cookie.Value)
	var visible []sessionView
	for _, session := range sessions {
		if !actor.IsAdmin && session.Username != actor.Username {
			continue
		}
		view := sessionView{sessionSummary: session, DeviceName: locale.T("Unknown device"), Current: session.ID == currentID || session.ParentID == currentID}
		if session.LinkLogin {
			view.DeviceName = locale.T("One-time link login")
		}
		for i := range devices {
			d := &devices[i]
			if d.Username != session.Username {
				continue
			}
			if session.DeviceID == d.ID {
				view.DeviceName = d.Name
				if view.Current {
					d.Current = true
				}
			}
			if session.DeviceID == d.ID || (session.DeviceID == 0 && !session.LinkLogin) {
				d.InUse = true
			}
		}
		if data.SessionsFilter.includes(session.Username) {
			visible = append(visible, view)
		}
	}
	data.Sessions = groupSessionViews(visible)
	for _, device := range devices {
		if data.DevicesFilter.includes(device.Username) {
			data.Devices = append(data.Devices, device)
		}
	}
	return data, nil
}

// Group by the gateway login, never by passkey or app origin. A SCAN snapshot
// can contain an app whose parent was absent from the earlier auth scan; omit
// it until a refresh sees both, rather than inventing a gateway row.
func groupSessionViews(visible []sessionView) []sessionView {
	var grouped []sessionView
	parents := make(map[string]int)
	for _, session := range visible {
		if session.Kind == "Gateway" {
			parents[session.ID] = len(grouped)
			grouped = append(grouped, session)
		}
	}
	for _, session := range visible {
		index, ok := parents[session.ParentID]
		if session.Kind != "Application" || !ok || grouped[index].Username != session.Username {
			continue
		}
		label := session.Origin
		if origin, err := url.Parse(session.Origin); err == nil && origin.Host != "" {
			label = origin.Host
		}
		grouped[index].Apps = append(grouped[index].Apps, appSessionView{sessionSummary: session.sessionSummary, Label: label})
	}
	for i := range grouped {
		apps := grouped[i].Apps
		sort.Slice(apps, func(i, j int) bool {
			if apps[i].Origin != apps[j].Origin {
				return apps[i].Origin < apps[j].Origin
			}
			return apps[i].ID < apps[j].ID
		})
		for start := 0; start < len(apps); {
			end := start + 1
			for end < len(apps) && apps[end].Origin == apps[start].Origin {
				end++
			}
			if end-start > 1 {
				for j := start; j < end; j++ {
					apps[j].Label += " · " + strconv.Itoa(j-start+1)
				}
			}
			start = end
		}
	}
	sort.Slice(grouped, func(i, j int) bool {
		if grouped[i].Username != grouped[j].Username {
			return grouped[i].Username < grouped[j].Username
		}
		return grouped[i].ID < grouped[j].ID
	})
	return grouped
}

func (s *Server) renderActivity(w http.ResponseWriter, r *http.Request, actor User, message string) {
	name := "activity"
	if panel := activityRefreshPanel(r); panel != "" {
		if panel == "users" && !actor.IsAdmin {
			s.writeError(w, r, http.StatusForbidden, "Administrator access required")
			return
		}
		name += "-" + panel
	}
	data, err := s.activity(r, actor)
	if err != nil {
		if errors.Is(err, errActivityUserFilter) {
			s.writeError(w, r, http.StatusBadRequest, "Invalid activity user. Refresh the page and choose an account.")
			return
		}
		status := http.StatusInternalServerError
		if errors.Is(err, errSessionStore) {
			status = http.StatusServiceUnavailable
		}
		logging.Fail(r.Context(), slog.LevelError, "load_activity", err)
		s.writeError(w, r, status, "Unable to load account activity. Try refreshing the panel.")
		return
	}
	data.Message = message
	s.render(w, r, 200, name, data)
}

// Mutations refresh the complete activity group so related device/session state
// stays consistent. A manual refresh replaces only the requested activity panel.
func activityRefreshPanel(r *http.Request) string {
	if r.Method == http.MethodGet && r.Header.Get("HX-Request") == "true" && (r.URL.Path == "/ui/activity" || r.URL.Path == "/ui/admin") {
		switch panel := r.Header.Get("HX-Target"); panel {
		case "devices", "sessions", "users":
			return panel
		}
	}
	return ""
}

func (s *Server) handleRenameDevice(w http.ResponseWriter, r *http.Request) {
	s.handleDeviceChange(w, r, true)
}

func (s *Server) handleRemoveDevice(w http.ResponseWriter, r *http.Request) {
	s.handleDeviceChange(w, r, false)
}

func (s *Server) handleDeviceChange(w http.ResponseWriter, r *http.Request, rename bool) {
	actor, ok := s.activityActor(w, r, http.MethodPost)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, 400, "Invalid form")
		return
	}
	id, err := strconv.ParseInt(r.PostForm.Get("device_id"), 10, 64)
	if err != nil || id <= 0 {
		s.writeError(w, r, 400, "Invalid device")
		return
	}
	message := "Device removed."
	if rename {
		name := strings.TrimSpace(r.PostForm.Get("device_name"))
		if !validDeviceName(name) {
			s.writeError(w, r, 400, "Device name must contain 1–80 characters without control characters")
			return
		}
		err = s.renameDevice(r.Context(), actor, id, name)
		message = "Device renamed."
	} else {
		err = s.removeDevice(r.Context(), actor, id)
	}
	if err != nil {
		switch {
		case errors.Is(err, sql.ErrNoRows):
			s.writeError(w, r, 404, "Device not found")
		case errors.Is(err, errDeviceInUse):
			s.writeError(w, r, 409, "End this device’s sessions before removing it. Older sessions with an unknown device must also be ended.")
		case errors.Is(err, errSessionStore):
			logging.Fail(r.Context(), slog.LevelError, "redis", err)
			s.writeError(w, r, 503, "Session storage unavailable")
		default:
			logging.Fail(r.Context(), slog.LevelError, "application", err)
			s.writeError(w, r, 500, "Unable to update device")
		}
		return
	}
	if rename {
		logging.For(r.Context()).Debug("Device renamed", "event", "device.renamed", "actor_user_id", userID(actor.ID), "device_id", id)
	} else {
		logging.For(r.Context()).Info("Device removed", "event", "device.removed", "actor_user_id", userID(actor.ID), "device_id", id)
	}
	s.renderActivity(w, r, actor, message)
}

func (s *Server) handleRemoveSession(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.activityActor(w, r, http.MethodPost)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, 400, "Invalid form")
		return
	}
	id, kind := r.PostForm.Get("session_id"), r.PostForm.Get("kind")
	if !validSessionID(id) || (kind != "Gateway" && kind != "Application") {
		s.writeError(w, r, 400, "Invalid session")
		return
	}
	sessions, err := s.sessions.ListSessions(r.Context())
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "redis", err)
		s.writeError(w, r, 503, "Session storage unavailable")
		return
	}
	cookie, _ := r.Cookie("auth")
	currentID := hashToken(cookie.Value)
	for _, session := range sessions {
		if session.ID != id || session.Kind != kind || (!actor.IsAdmin && session.Username != actor.Username) {
			continue
		}
		if session.ID == currentID || session.ParentID == currentID {
			s.writeError(w, r, 409, "This browser’s sessions are in use. Use Sign out to end them.")
			return
		}
		if err := s.sessions.DeleteSession(r.Context(), kind, id); err != nil {
			logging.Fail(r.Context(), slog.LevelError, "application", err)
			s.writeError(w, r, 503, "Unable to remove session")
			return
		}
		logging.For(r.Context()).Info("Session revoked", "event", "session.revoked", "actor_user_id", userID(actor.ID), "session_kind", kind)
		s.renderActivity(w, r, actor, "Session removed.")
		return
	}
	s.writeError(w, r, 404, "Session not found")
}

func (s *Server) handleRemoveAppSessions(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.activityActor(w, r, http.MethodPost)
	if !ok {
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, 400, "Invalid form")
		return
	}
	parentID, ids := r.PostForm.Get("gateway_id"), r.PostForm["session_id"]
	if !validSessionID(parentID) || len(ids) == 0 {
		s.writeError(w, r, 400, "Select at least one app session")
		return
	}
	selected := make(map[string]bool, len(ids))
	for _, id := range ids {
		if !validSessionID(id) || selected[id] {
			s.writeError(w, r, 400, "Invalid session")
			return
		}
		selected[id] = true
	}
	sessions, err := s.sessions.ListSessions(r.Context())
	if err != nil {
		logging.Fail(r.Context(), slog.LevelError, "redis", err)
		s.writeError(w, r, 503, "Session storage unavailable")
		return
	}
	var parent *sessionSummary
	for _, session := range sessions {
		if session.Kind == "Gateway" && session.ID == parentID && (actor.IsAdmin || session.Username == actor.Username) {
			parent = &session
			break
		}
	}
	if parent == nil {
		s.writeError(w, r, 404, "Session not found")
		return
	}
	cookie, _ := r.Cookie("auth")
	if parentID == hashToken(cookie.Value) {
		s.writeError(w, r, 409, "This browser’s sessions are in use. Use Sign out to end them.")
		return
	}
	// Authorize the entire selection before deleting anything. Records are
	// immutable, and all selected keys are deleted together in one Redis DEL.
	for _, session := range sessions {
		if session.Kind == "Application" && session.ParentID == parentID && session.Username == parent.Username {
			delete(selected, session.ID)
		}
	}
	if len(selected) != 0 {
		s.writeError(w, r, 404, "App session not found. Refresh sessions and try again.")
		return
	}
	if err := s.sessions.DeleteAppSessions(r.Context(), ids); err != nil {
		logging.Fail(r.Context(), slog.LevelError, "redis", err)
		s.writeError(w, r, 503, "Unable to delete app sessions. Refresh sessions to check their status before retrying.")
		return
	}
	logging.For(r.Context()).Info("App sessions revoked", "event", "session.revoked", "actor_user_id", userID(actor.ID), "session_kind", "Application", "session_count", len(ids))
	s.renderActivity(w, r, actor, "App sessions deleted. The gateway session is still active.")
}
