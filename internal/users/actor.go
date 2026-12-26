package users

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/torob/certhub/internal/storage"
)

// ErrActorRevoked reports that the acting User lost access after the request
// was authenticated: the User was disabled, or the session ended.
var ErrActorRevoked = errors.New("acting user no longer has access")

// ReloadActor returns the current global role of the acting User. A write
// transaction must call it before it uses the role of an authenticated
// request, because an admin can demote or disable the User, or revoke the
// session, between the authentication and the write.
//
// The User row stays locked until the transaction ends. A concurrent demotion,
// disable, or account recovery then waits for this write, or this call sees its
// result. The lock is not a share lock: new share locks do not wait for a queued
// demotion, so a User who repeats writes could hold it off. sessionID is
// optional, because system actors have no session. The error is ErrActorRevoked
// when the User has no access any more.
func ReloadActor(ctx context.Context, db storage.DBTX, userID, sessionID string) (GlobalRole, error) {
	if err := storage.ValidateUUID(userID, "user_id"); err != nil {
		return "", ErrActorRevoked
	}
	var role, status string
	err := db.QueryRow(ctx, `
select global_role, status
from users
where id = $1
for no key update`, userID).Scan(&role, &status)
	if errors.Is(err, storage.ErrNoRows) {
		return "", ErrActorRevoked
	}
	if err != nil {
		return "", fmt.Errorf("lock acting user: %w", err)
	}
	if err := requireActiveActor(ctx, db, userID, sessionID, Status(status)); err != nil {
		return "", err
	}
	return GlobalRole(role), nil
}

// ReloadActorAndLockUser is ReloadActor for a write that changes the User
// targetID. It also locks the target row for update and returns it. It takes
// both locks in ID order, so two admins who change each other at the same time
// do not deadlock. The error is storage.ErrNoRows when the target does not
// exist and the actor still has access.
func ReloadActorAndLockUser(ctx context.Context, db storage.DBTX, actorID, sessionID, targetID string) (GlobalRole, User, error) {
	repo := NewRepository(db)
	if strings.EqualFold(actorID, targetID) {
		target, err := repo.GetForUpdate(ctx, targetID)
		if errors.Is(err, storage.ErrNoRows) {
			return "", User{}, ErrActorRevoked
		}
		if err != nil {
			return "", User{}, err
		}
		if err := requireActiveActor(ctx, db, target.ID, sessionID, target.Status); err != nil {
			return "", User{}, err
		}
		return target.GlobalRole, target, nil
	}
	if strings.ToLower(targetID) < strings.ToLower(actorID) {
		target, targetErr := repo.GetForUpdate(ctx, targetID)
		if targetErr != nil && !errors.Is(targetErr, storage.ErrNoRows) {
			return "", User{}, targetErr
		}
		role, err := ReloadActor(ctx, db, actorID, sessionID)
		if err != nil {
			return "", User{}, err
		}
		return role, target, targetErr
	}
	role, err := ReloadActor(ctx, db, actorID, sessionID)
	if err != nil {
		return "", User{}, err
	}
	target, err := repo.GetForUpdate(ctx, targetID)
	if err != nil {
		return "", User{}, err
	}
	return role, target, nil
}

// requireActiveActor checks the session in a second statement. The first one
// can wait for a lock, and its snapshot is then older than the commit that
// revoked the session.
func requireActiveActor(ctx context.Context, db storage.DBTX, userID, sessionID string, status Status) error {
	if status != StatusActive {
		return ErrActorRevoked
	}
	if sessionID == "" {
		return nil
	}
	if err := storage.ValidateUUID(sessionID, "session_id"); err != nil {
		return ErrActorRevoked
	}
	var active bool
	if err := db.QueryRow(ctx, `
select exists (
    select 1
    from user_sessions
    where id = $1
      and user_id = $2
      and status = 'active'
      and session_expires_at > now()
)`, sessionID, userID).Scan(&active); err != nil {
		return fmt.Errorf("check acting user session: %w", err)
	}
	if !active {
		return ErrActorRevoked
	}
	return nil
}
