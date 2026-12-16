package ctxmutex

import (
	"context"
	"errors"
	"sync"
	"testing"
)

// A wait that its context ends leaves the lock as it was: held by its
// holder, and free for the next one once released.
func TestAnAbandonedWaitLeavesTheLockToItsHolder(t *testing.T) {
	var m Mutex
	if err := m.Lock(t.Context()); err != nil {
		t.Fatal(err)
	}
	ended, cancel := context.WithCancel(t.Context())
	cancel()
	if err := m.Lock(ended); !errors.Is(err, context.Canceled) {
		t.Fatalf("Lock of a held lock under an ended context: %v, want context.Canceled", err)
	}
	if m.TryLock() {
		t.Fatal("the abandoned wait released the lock its holder has")
	}
	m.Unlock()
	if err := m.Lock(ended); err != nil {
		t.Fatalf("Lock of a free lock: %v, want nil", err)
	}
	m.Unlock()
}

func TestOneHolderAtATime(t *testing.T) {
	var m Mutex
	var wg sync.WaitGroup
	n := 0 // under m: the race detector watches it
	for range 8 {
		wg.Go(func() {
			for range 100 {
				if err := m.Lock(context.Background()); err != nil {
					t.Error(err)
					return
				}
				n++
				m.Unlock()
			}
		})
	}
	wg.Wait()
	if n != 800 {
		t.Errorf("%d increments under the lock, want 800", n)
	}
}

func TestUnlockOfAnUnlockedMutexPanics(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Error("Unlock of an unlocked Mutex returned")
		}
	}()
	var m Mutex
	m.Unlock()
}
