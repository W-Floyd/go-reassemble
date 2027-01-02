package membudget

import (
	"context"
	"testing"
	"time"
)

func TestBudget(t *testing.T) {
	b := New(100)
	a, err := b.Acquire(t.Context(), 60)
	if err != nil {
		t.Fatal(err)
	}
	if k := b.UpTo(9, 15); k != 2 {
		t.Errorf("%d shares of 15 beside 60, want 2", k)
	}
	b.Release(30)
	ctx, cancel := context.WithCancel(t.Context())
	gone := make(chan error)
	go func() { _, err := b.Acquire(ctx, 50); gone <- err }()
	cancel()
	if err := <-gone; err != context.Canceled {
		t.Errorf("cancelled, waiting: %v", err)
	}
	got := make(chan func())
	go func() { r, _ := b.Acquire(t.Context(), 500); got <- r }()
	select {
	case <-got:
		t.Error("one over all of it, beside another")
	case <-time.After(20 * time.Millisecond):
	}
	a()
	r := <-got // alone
	if k := b.UpTo(9, 1); k != 0 {
		t.Errorf("%d shares past the limit", k)
	}
	r()
	if b.used != 0 {
		t.Errorf("%d bytes held at the end", b.used)
	}
}
