// Package ctxmutex provides a mutual exclusion lock whose wait ends with a
// context, for the connectors whose calls run one at a time on one connection.
package ctxmutex

import (
	"context"
	"sync"
)

// Mutex is a lock like [sync.Mutex], whose Lock gives up when its context
// ends. The zero value is unlocked. Waiters take it in the order they came.
type Mutex struct {
	once sync.Once
	held chan struct{} // holds one value while the lock is taken
}

func (m *Mutex) slot() chan struct{} {
	m.once.Do(func() { m.held = make(chan struct{}, 1) })
	return m.held
}

// Lock takes the lock, or returns ctx's error once ctx ends without it. A
// free lock is taken even when ctx has already ended.
func (m *Mutex) Lock(ctx context.Context) error {
	if m.TryLock() {
		return nil
	}
	select {
	case m.slot() <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// TryLock takes the lock if it is free, and reports whether it did.
func (m *Mutex) TryLock() bool {
	select {
	case m.slot() <- struct{}{}:
		return true
	default:
		return false
	}
}

// Unlock releases the lock. It panics when the lock is not held.
func (m *Mutex) Unlock() {
	select {
	case <-m.slot():
	default:
		panic("ctxmutex: Unlock of an unlocked Mutex")
	}
}
