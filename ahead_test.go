package reassemble

import (
	"bytes"
	"context"
	"io"
	"testing"
	"time"
)

// TestAheadGroups checks that a build's first chunk ahead is not held back by another
// build's unread inputs holding the whole budget.
func TestAheadGroups(t *testing.T) {
	defer func(old int64) { BuildAhead = old }(BuildAhead)
	BuildAhead = aheadChunk
	data := bytes.Repeat([]byte{7}, 4*aheadChunk)
	open := func(ctx context.Context) *aheadReader {
		return newAheadReader(ctx, io.NopCloser(bytes.NewReader(data)), int64(len(data)))
	}
	bg := withAheadGroup(context.Background())
	var unread []*aheadReader
	for range 4 {
		unread = append(unread, open(bg))
	}
	defer func() {
		for _, r := range unread {
			r.Close()
		}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		budget.mu.Lock()
		used := budget.used
		budget.mu.Unlock()
		if used >= BuildAhead || time.Now().After(deadline) {
			break
		}
		time.Sleep(time.Millisecond)
	}
	r := open(withAheadGroup(context.Background()))
	defer r.Close()
	got := make(chan bool, 1)
	go func() {
		r.mu.Lock()
		defer r.mu.Unlock()
		for len(r.q) == 0 && r.err == nil {
			r.cond.Wait()
		}
		got <- len(r.q) > 0
	}()
	select {
	case ok := <-got:
		if !ok {
			t.Fatal(r.err)
		}
	case <-time.After(5 * time.Second):
		r.Close()
		t.Fatal("a build's first chunk ahead waited on another build's unread inputs")
	}
}

func TestAheadOK(t *testing.T) {
	defer func(old int64) { BuildAheadSmall = old }(BuildAheadSmall)
	const mib = 1 << 20
	for _, tt := range []struct {
		name        string
		small, size int64
		want        int // inputs of size started ahead
	}{
		{"4 MiB chunks, 16 MiB", 16 * mib, 4 * mib, 4},
		{"4 MiB chunks, 64 MiB", 64 * mib, 4 * mib, 16},
		{"large inputs, 64 MiB", 64 * mib, 200 * mib, 2},
		{"tiny inputs, 64 MiB", 64 * mib, 1 << 10, 128},
		{"none small", 0, 1 << 10, 2},
	} {
		t.Run(tt.name, func(t *testing.T) {
			BuildAheadSmall = tt.small
			n := 0
			for aheadOK(n+1, int64(n)*tt.size, tt.size) {
				n++
			}
			if n != tt.want {
				t.Errorf("%d started ahead, want %d", n, tt.want)
			}
		})
	}
}
