package audit

import (
	"context"
	"errors"
	"strings"

	"github.com/torob/certhub/internal/storage"
)

var (
	ErrAuditServiceUnavailable = errors.New("audit service unavailable")
	ErrForbidden               = errors.New("forbidden")
	ErrInvalidRequest          = errors.New("invalid request")
)

type EventStore interface {
	List(context.Context, ListEventsParams) ([]Event, error)
	Count(context.Context, ListEventsParams) (int64, error)
}

type ApplicationVisibilityReader interface {
	// ApplicationGrantRole returns the role of the User's grant on the
	// Application. It is empty when the User has no grant.
	ApplicationGrantRole(ctx context.Context, applicationID, userID string) (string, error)
}

// managerRole is the grant role that may read the grants, tokens, domain
// scopes, and issuer allowlist of an Application.
const managerRole = "manager"

type Actor struct {
	ID         string
	GlobalRole string
}

type ListEventsResult struct {
	Events []Event
	Limit  int
	Offset int
	Total  int64
}

type Service struct {
	repo       EventStore
	visibility ApplicationVisibilityReader
}

type ServiceConfig struct {
	Repository        EventStore
	ApplicationReader ApplicationVisibilityReader
}

func NewService(cfg ServiceConfig) *Service {
	return &Service{repo: cfg.Repository, visibility: cfg.ApplicationReader}
}

func (s *Service) ListEvents(ctx context.Context, actor Actor, params ListEventsParams) (ListEventsResult, error) {
	if err := s.ready(); err != nil {
		return ListEventsResult{}, err
	}
	opts, err := storage.NormalizeListOptions(params.ListOptions)
	if err != nil {
		return ListEventsResult{}, ErrInvalidRequest
	}
	params.ListOptions = opts
	if err := validateList(params); err != nil {
		return ListEventsResult{}, ErrInvalidRequest
	}
	params.Actions = dedupeStrings(params.Actions)
	params.IncludeUserLabels = actor.admin()
	params.RestrictedReaderID = nil
	if !actor.admin() {
		if s.visibility == nil {
			return ListEventsResult{}, ErrAuditServiceUnavailable
		}
		if params.ScopeApplicationID == nil {
			return ListEventsResult{}, ErrForbidden
		}
		// The role counts for this Application only: the same User can be a
		// manager of another one.
		role, err := s.visibility.ApplicationGrantRole(ctx, *params.ScopeApplicationID, actor.ID)
		if err != nil {
			return ListEventsResult{}, err
		}
		if role == "" {
			return ListEventsResult{}, ErrForbidden
		}
		params.VisibleApplicationIDs = []string{*params.ScopeApplicationID}
		if role != managerRole {
			params.RestrictedReaderID = &actor.ID
		}
	}
	events, err := s.repo.List(ctx, params)
	if err != nil {
		return ListEventsResult{}, classifyServiceReadError(err)
	}
	total, err := s.repo.Count(ctx, params)
	if err != nil {
		return ListEventsResult{}, classifyServiceReadError(err)
	}
	return ListEventsResult{Events: events, Limit: opts.Limit, Offset: opts.Offset, Total: total}, nil
}

func (s *Service) ready() error {
	if s == nil || s.repo == nil {
		return ErrAuditServiceUnavailable
	}
	return nil
}

func (a Actor) admin() bool {
	return a.GlobalRole == "admin"
}

func dedupeStrings(values []string) []string {
	out := make([]string, 0, len(values))
	for _, value := range values {
		if !containsString(out, value) {
			out = append(out, value)
		}
	}
	return out
}

func containsString(values []string, target string) bool {
	for _, value := range values {
		if value == target {
			return true
		}
	}
	return false
}

func classifyServiceReadError(err error) error {
	if err == nil {
		return nil
	}
	if errors.Is(err, storage.ErrNoRows) {
		return ErrInvalidRequest
	}
	if !strings.Contains(err.Error(), "postgresql") {
		return ErrInvalidRequest
	}
	return err
}
