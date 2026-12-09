package app

import (
	"database/sql"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func renameForm(user User, name string) string {
	return url.Values{"user_id": {userID(user.ID)}, "username": {name}}.Encode()
}

func TestPostgresRenamePreservesPasskeyAndAccount(t *testing.T) {
	s := postgresServer(t)
	addUser(t, s, "admin", true)
	alice := addUser(t, s, "Alice", false)
	credential, key, _ := signingDevice(t, s, alice)
	app := mintRedisAppSession(t, s.sessions.(*redisSessions), "Alice-session")
	link := issueLink(t, s, "admin", "Alice", 60)
	registration, err := s.registrationFromLink(t.Context(), link)
	require.NoError(t, err)
	w := request(s, "POST", "/api/login/begin", `{"username":"Alice"}`, "")
	require.Equal(t, 200, w.Code)
	oldSID := w.Result().Cookies()[0].Value
	_, oldSD, _, err := s.sessions.GetLogin(t.Context(), oldSID)
	require.NoError(t, err)
	w = request(s, "POST", "/ui/users/rename", renameForm(alice, " New.Name "), "admin-session")
	require.Equal(t, 200, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `id="link-account" hx-swap-oob="innerHTML"`)
	renamed, err := s.getUserByUsername(t.Context(), "new.name")
	require.NoError(t, err)
	assert.Equal(t, alice.ID, renamed.ID)
	assert.Equal(t, alice.IsAdmin, renamed.IsAdmin)
	assert.Equal(t, alice.Disabled, renamed.Disabled)
	_, live, err := s.sessions.GetAuth(t.Context(), "Alice-session")
	require.NoError(t, err)
	assert.False(t, live)
	_, live, err = s.sessions.getAppAuth(t.Context(), app, testAppOrigin)
	require.NoError(t, err)
	assert.False(t, live)
	_, live, err = s.sessions.GetAuth(t.Context(), "admin-session")
	require.NoError(t, err)
	assert.True(t, live)
	_, err = s.getUserByUsername(t.Context(), "Alice")
	assert.ErrorIs(t, err, sql.ErrNoRows)
	// Reusing the old name cannot give an old ceremony access to either account.
	addUser(t, s, "Alice", false)
	w = loginFinishRequest(s, oldSID, signedAssertion(t, s, key, credential.ID, alice.ID, oldSD.Challenge, s.cfg.Origin))
	assert.Equal(t, 401, w.Code)
	ok, err := s.completeDeviceLogin(t.Context(), oldSID, "stale", alice, credential)
	assert.False(t, ok)
	assert.ErrorIs(t, err, errUserDisabled)
	assert.ErrorIs(t, s.completeRegistration(t.Context(), registration, &webauthn.Credential{ID: []byte("stale")}), errRegistrationUnavailable)
	fresh, err := s.registrationFromLink(t.Context(), link)
	require.NoError(t, err)
	assert.Equal(t, "New.Name", fresh.User.Username)
	require.NoError(t, s.completeRegistration(t.Context(), fresh, &webauthn.Credential{ID: []byte("fresh")}))
	// The same key signs a fresh challenge using the renamed account's original UUID.
	w = request(s, "POST", "/api/login/begin", `{"username":"new.name"}`, "")
	require.Equal(t, 200, w.Code)
	sid := w.Result().Cookies()[0].Value
	_, sd, _, err := s.sessions.GetLogin(t.Context(), sid)
	require.NoError(t, err)
	w = loginFinishRequest(s, sid, signedAssertion(t, s, key, credential.ID, alice.ID, sd.Challenge, s.cfg.Origin))
	require.Equal(t, 200, w.Code, w.Body.String())
}

func TestPostgresRenameValidationAndFailures(t *testing.T) {
	s := postgresServer(t)
	admin := addUser(t, s, "admin", true)
	alice := addUser(t, s, "Alice", false)
	addUser(t, s, "Bob", false)
	assert.Equal(t, 401, request(s, "POST", "/ui/users/rename", renameForm(alice, "New"), "").Code)
	assert.Equal(t, 403, request(s, "POST", "/ui/users/rename", renameForm(alice, "New"), "Alice-session").Code)
	for _, body := range []string{"user_id=bad&username=New", "username=New", renameForm(alice, "bad name"), renameForm(alice, strings.Repeat("x", 65)), renameForm(alice, "álîce"), renameForm(alice, ""), renameForm(alice, "New") + "&username=Other"} {
		assert.Equal(t, 400, request(s, "POST", "/ui/users/rename", body, "admin-session").Code, body)
	}
	assert.Equal(t, 404, request(s, "POST", "/ui/users/rename", "user_id="+uuid.NewString()+"&username=New", "admin-session").Code)
	assert.Equal(t, 409, request(s, "POST", "/ui/users/rename", renameForm(alice, "bOb"), "admin-session").Code)
	_, live, err := s.sessions.GetAuth(t.Context(), "Alice-session")
	require.NoError(t, err)
	assert.True(t, live, "a conflict must not sign out the target")
	require.NoError(t, s.renameUser(t.Context(), admin, alice.ID, "Alice"))
	_, live, err = s.sessions.GetAuth(t.Context(), "Alice-session")
	require.NoError(t, err)
	assert.True(t, live, "unchanged name must not sign out the target")
	original := s.sessions
	s.sessions = failedUserRevocation{original}
	assert.Error(t, s.renameUser(t.Context(), admin, alice.ID, "New"))
	user, err := s.getUserByUsername(t.Context(), "Alice")
	require.NoError(t, err)
	assert.Equal(t, alice.ID, user.ID)
	s.sessions = original
	require.NoError(t, s.renameUser(t.Context(), admin, alice.ID, "ALICE"))
	user, err = s.getUserByUsername(t.Context(), "alice")
	require.NoError(t, err)
	assert.Equal(t, "ALICE", user.Username)
	// A previously authenticated actor must still have live administrator authority.
	_, err = s.db.Exec(`UPDATE users SET is_admin=FALSE WHERE id=$1`, admin.ID)
	require.NoError(t, err)
	assert.ErrorIs(t, s.renameUser(t.Context(), admin, alice.ID, "Other"), errUserAccessForbidden)
}

func TestPostgresSelfRenameSignsOut(t *testing.T) {
	s := postgresServer(t)
	admin := addUser(t, s, "admin", true)
	w := request(s, "POST", "/ui/users/rename", renameForm(admin, "renamed-admin"), "admin-session")
	require.Equal(t, 200, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `data-webauthn="login"`)
	assert.NotContains(t, w.Body.String(), `id="users"`)
	user, err := s.getUserByUsername(t.Context(), "renamed-admin")
	require.NoError(t, err)
	assert.True(t, user.IsAdmin)
}

func TestUserRenameTemplateAndErrorTarget(t *testing.T) {
	s := unitServer()
	actor := User{Username: "admin", IsAdmin: true}
	w := httptest.NewRecorder()
	s.render(w, httptest.NewRequest("GET", "/", nil), 200, "activity-users", viewData{User: &actor, AdminUsers: []adminUser{{User: actor, UUID: "self"}}})
	require.Equal(t, 200, w.Code)
	assert.Contains(t, w.Body.String(), `data-edit-user="user-rename-self"`)
	assert.Contains(t, w.Body.String(), `hx-post="/ui/users/rename"`)
	assert.Contains(t, w.Body.String(), `name="username" value="admin"`)
	assert.Contains(t, w.Body.String(), "existing passkeys will still work")
	r := httptest.NewRequest("POST", "/ui/users/rename", nil)
	r.Header.Set("HX-Request", "true")
	w = httptest.NewRecorder()
	s.handler().ServeHTTP(w, r)
	assert.Equal(t, 403, w.Code)
	assert.Equal(t, "#users-feedback", w.Header().Get("HX-Retarget"))
}

func TestPostgresRenameWaitsForLogin(t *testing.T) {
	s := postgresServer(t)
	admin := addUser(t, s, "admin", true)
	alice := addUser(t, s, "alice", false)
	_, credential := addDevice(t, s, alice, "Phone")
	require.NoError(t, s.sessions.PutLogin(t.Context(), "pending", alice.Username, webauthn.SessionData{}))
	paused := pausedLogin{s.sessions, make(chan struct{}), make(chan struct{})}
	loginServer := &Server{db: s.db, sessions: paused}
	loginDone, renameDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := loginServer.completeDeviceLogin(t.Context(), "pending", "racing", alice, credential)
		loginDone <- err
	}()
	<-paused.entered
	go func() { renameDone <- s.renameUser(t.Context(), admin, alice.ID, "new") }()
	select {
	case err := <-renameDone:
		t.Fatalf("rename passed an in-flight login: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(paused.resume)
	require.NoError(t, <-loginDone)
	require.NoError(t, <-renameDone)
	_, live, err := s.sessions.GetAuth(t.Context(), "racing")
	require.NoError(t, err)
	assert.False(t, live, "in-flight login escaped revocation")
}
