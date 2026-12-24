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
	defer SetBuildAhead(SetBuildAhead(aheadChunk))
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
		if used >= aheadChunk || time.Now().After(deadline) {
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
			defer SetBuildAheadSmall(SetBuildAheadSmall(tt.small))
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

// TestSetBuildAheadWakes checks that a fill waiting on a full budget goes on once it is raised.
func TestSetBuildAheadWakes(t *testing.T) {
	defer SetBuildAhead(SetBuildAhead(aheadChunk))
	data := bytes.Repeat([]byte{7}, 3*aheadChunk)
	r := newAheadReader(withAheadGroup(context.Background()), io.NopCloser(bytes.NewReader(data)), int64(len(data)))
	defer r.Close()
	held := func(n int) bool {
		for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(time.Millisecond) {
			r.mu.Lock()
			k := len(r.q)
			r.mu.Unlock()
			budget.mu.Lock()
			waiting := budget.wait.Len()
			budget.mu.Unlock()
			if k == n && (n == 3 || waiting == 1) {
				return true
			}
		}
		return false
	}
	if !held(1) {
		t.Fatal("not one chunk held and the next waiting")
	}
	SetBuildAhead(8 * aheadChunk)
	if !held(3) {
		t.Fatal("a raised budget did not let the build go on")
	}
}
