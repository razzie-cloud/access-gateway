package app

import (
	"context"
	"database/sql"
	"errors"
	"log/slog"
	"net/http"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/razzie-cloud/access-gateway/internal/logging"
)

func (s *Server) renameUser(ctx context.Context, actor User, targetID []byte, username string) error {
	if !validUsername(username) {
		return errors.New(usernameValidationMessage)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// Use the access-change lock order and recheck authority after waiting.
	rows, err := tx.QueryContext(ctx, `SELECT id,username,is_admin,disabled FROM users
 WHERE id=$1 OR id=$2 ORDER BY id FOR UPDATE`, actor.ID, targetID)
	if err != nil {
		return err
	}
	var target User
	allowed := false
	for rows.Next() {
		var user User
		if err := rows.Scan(&user.ID, &user.Username, &user.IsAdmin, &user.Disabled); err != nil {
			rows.Close()
			return err
		}
		if equalID(user.ID, actor.ID) {
			allowed = user.IsAdmin && !user.Disabled && user.Username == actor.Username
		}
		if equalID(user.ID, targetID) {
			target = user
		}
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return err
	}
	if !allowed {
		return errUserAccessForbidden
	}
	if len(target.ID) == 0 {
		return sql.ErrNoRows
	}
	if target.Username == username {
		return nil
	}
	// Claim the unique name before revoking sessions, so conflicts leave logins
	// intact. The update stays uncommitted until old-name sessions are removed.
	if _, err := tx.ExecContext(ctx, `UPDATE users SET username=$2 WHERE id=$1`, targetID, username); err != nil {
		var pgErr *pgconn.PgError
		if errors.As(err, &pgErr) && pgErr.Code == "23505" {
			return errUsernameTaken
		}
		return err
	}
	if err := s.sessions.RevokeUserSessions(ctx, target.Username); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Server) handleRenameUser(w http.ResponseWriter, r *http.Request) {
	actor, ok := s.activityActor(w, r, http.MethodPost)
	if !ok {
		return
	}
	if !actor.IsAdmin {
		s.writeError(w, r, http.StatusForbidden, "Administrator access required")
		return
	}
	if err := r.ParseForm(); err != nil {
		s.writeError(w, r, http.StatusBadRequest, "Invalid form")
		return
	}
	id, err := uuid.Parse(r.PostForm.Get("user_id"))
	username := strings.TrimSpace(r.PostForm.Get("username"))
	if err != nil || len(r.PostForm["user_id"]) != 1 || len(r.PostForm["username"]) != 1 {
		s.writeError(w, r, http.StatusBadRequest, "Choose a user and a new username")
		return
	}
	if !validUsername(username) {
		s.writeError(w, r, http.StatusBadRequest, usernameValidationMessage)
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	if err := s.renameUser(ctx, actor, id[:], username); err != nil {
		switch {
		case errors.Is(err, errUserAccessForbidden):
			s.writeError(w, r, http.StatusForbidden, "Administrator access required")
		case errors.Is(err, sql.ErrNoRows):
			s.writeError(w, r, http.StatusNotFound, "User not found")
		case errors.Is(err, errUsernameTaken):
			s.writeError(w, r, http.StatusConflict, "That username already exists")
		default:
			logging.Fail(r.Context(), slog.LevelError, "user_rename", err)
			s.writeError(w, r, http.StatusServiceUnavailable, "Unable to rename user. Refresh Users before retrying; sessions may have been signed out.")
		}
		return
	}
	logging.For(r.Context()).Info("User renamed", "event", "user.renamed", "actor_user_id", userID(actor.ID), "target_user_id", id.String())
	message := "Username saved. After a name change, sign in again with the new name and your existing passkey."
	if !equalID(actor.ID, id[:]) {
		data, err := s.activity(r, actor)
		if err != nil {
			s.writeError(w, r, http.StatusServiceUnavailable, "User renamed, but unable to refresh accounts. Reload the page.")
			return
		}
		for _, user := range data.AdminUsers {
			data.Users = append(data.Users, user.User)
		}
		data.UsersMessage = message
		s.render(w, r, http.StatusOK, "user-renamed", data)
		return
	}
	data, err := s.state(r)
	if err != nil {
		s.writeError(w, r, http.StatusServiceUnavailable, "User renamed, but unable to refresh accounts. Reload the page.")
		return
	}
	data.Message = message
	// Self-renames refresh the signed-out account and header together.
	w.Header().Set("HX-Retarget", "#content")
	w.Header().Set("HX-Reswap", "innerHTML")
	s.render(w, r, http.StatusOK, "state", data)
}
