package certificates

import (
	"context"
	"sync"
)

// creationGate lets one creation of each caller, an application or a user, at a
// time into a transaction.
// The creations of one application wait for each other in the database, and
// each waiting transaction holds a connection that other requests need.
type creationGate struct {
	mu     sync.Mutex
	queues map[string]*creationQueue
}

type creationQueue struct {
	// callers counts the requests that have the turn or wait for it.
	callers int
	turn    chan struct{}
}

func newCreationGate() *creationGate {
	return &creationGate{queues: map[string]*creationQueue{}}
}

// enter waits for the turn of the caller. The returned function ends the turn.
func (g *creationGate) enter(ctx context.Context, caller string) (func(), error) {
	g.mu.Lock()
	queue := g.queues[caller]
	if queue == nil {
		queue = &creationQueue{turn: make(chan struct{}, 1)}
		g.queues[caller] = queue
	}
	queue.callers++
	g.mu.Unlock()
	leave := func() {
		g.mu.Lock()
		defer g.mu.Unlock()
		if queue.callers--; queue.callers == 0 {
			delete(g.queues, caller)
		}
	}
	select {
	case queue.turn <- struct{}{}:
		return func() {
			<-queue.turn
			leave()
		}, nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	}
}
