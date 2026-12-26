package auth

import (
	"context"
	"maps"
	"sync"
	"time"
)

// Limits for the audit events of failures that cost the client nothing. The
// audit table is append-only, so one row for each such request would let any
// client fill the database.
const (
	anonymousAuditWindow        = 5 * time.Minute
	anonymousAuditRowsPerSource = 3
	anonymousAuditRowsPerReason = 20
)

// anonymousAuditLimiter decides which of these failures get an audit row. Each
// reason has its own window, so a flood of one kind does not hide another one.
type anonymousAuditLimiter struct {
	now     func() time.Time
	mu      sync.Mutex
	windows map[string]*anonymousAuditCount
}

type anonymousAuditCount struct {
	end        time.Time
	rows       int
	bySource   map[string]int
	suppressed int64
}

func newAnonymousAuditLimiter() *anonymousAuditLimiter {
	return &anonymousAuditLimiter{now: time.Now, windows: map[string]*anonymousAuditCount{}}
}

// admit reports whether a failure gets a row. The row then has to name the
// number of failures with this reason that got none since the last row.
func (l *anonymousAuditLimiter) admit(reason, sourceIP string) (suppressed int64, ok bool) {
	source := sourceKey(sourceIP)
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	count := l.windows[reason]
	if count == nil {
		count = &anonymousAuditCount{}
		l.windows[reason] = count
	}
	if !now.Before(count.end) {
		count.end = now.Add(anonymousAuditWindow)
		count.rows = 0
		count.bySource = map[string]int{}
	}
	if count.rows >= anonymousAuditRowsPerReason || count.bySource[source] >= anonymousAuditRowsPerSource {
		count.suppressed++
		return 0, false
	}
	count.rows++
	count.bySource[source]++
	suppressed, count.suppressed = count.suppressed, 0
	return suppressed, true
}

// restore counts failures again whose row was not stored.
func (l *anonymousAuditLimiter) restore(reason string, suppressed int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.windows[reason].suppressed += suppressed
}

// auditAnonymousFailure writes the audit event of a failure that needs neither
// a valid credential nor an Argon2id run, within the limits above.
func (s *Service) auditAnonymousFailure(ctx context.Context, action, targetType string, targetID *string, auditCtx AuditContext, reason string, metadata map[string]any) {
	suppressed, ok := s.auditLimiter.admit(action+" "+reason, auditCtx.SourceIP)
	if !ok {
		return
	}
	event := map[string]any{"reason": reason}
	maps.Copy(event, metadata)
	if suppressed > 0 {
		event["suppressed_events"] = suppressed
	}
	if err := s.auditSystemFailure(ctx, action, targetType, targetID, auditCtx, event); err != nil {
		s.auditLimiter.restore(action+" "+reason, suppressed+1)
	}
}
