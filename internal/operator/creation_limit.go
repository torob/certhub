package operator

import (
	"maps"
	"sync"
	"time"
)

// defaultMaxNewCertificatesPerDay is half of the default limit that the server
// has for one Application. All namespaces of an operator share one Application,
// so one namespace must not use up its limit.
const defaultMaxNewCertificatesPerDay = 500

// creationLimiter limits the new Certhub certificates of each namespace in 24
// hours. A namespace can create half of them at once, and gets the other half
// back in equal steps over the day. A nil limiter limits nothing.
//
// It is a token bucket. For a namespace it keeps only the time at which the
// bucket is full again: each new certificate moves that time by interval.
type creationLimiter struct {
	burst    int
	interval time.Duration

	mu     sync.Mutex
	fullAt map[string]time.Time
}

// newCreationLimiter returns nil for 0, which means no limit.
func newCreationLimiter(perDay int) *creationLimiter {
	if perDay <= 0 {
		return nil
	}
	burst := (perDay + 1) / 2
	return &creationLimiter{
		burst:    burst,
		interval: 24 * time.Hour / time.Duration(max(perDay-burst, 1)),
		fullAt:   map[string]time.Time{},
	}
}

// take uses one token of the namespace. Without a token it returns the time
// until the next one.
func (l *creationLimiter) take(namespace string, now time.Time) time.Duration {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	maps.DeleteFunc(l.fullAt, func(_ string, fullAt time.Time) bool { return !fullAt.After(now) })
	fullAt, ok := l.fullAt[namespace]
	if !ok {
		fullAt = now
	}
	fullAt = fullAt.Add(l.interval)
	if wait := fullAt.Sub(now) - time.Duration(l.burst)*l.interval; wait > 0 {
		return wait
	}
	l.fullAt[namespace] = fullAt
	return 0
}

// giveBack returns the token of a request that created no certificate.
func (l *creationLimiter) giveBack(namespace string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if fullAt, ok := l.fullAt[namespace]; ok {
		l.fullAt[namespace] = fullAt.Add(-l.interval)
	}
}
