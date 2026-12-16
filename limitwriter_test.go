package reassemble

import (
	"errors"
	"io"
	"strings"
	"testing"
)

// errAfterWriter accepts the first accept bytes of a write, then fails: the partial
// downstream write behind it — the bytes the downstream took before it broke.
type errAfterWriter struct {
	accept int
	err    error
}

func (w *errAfterWriter) Write(p []byte) (int, error) {
	if len(p) > w.accept {
		n := w.accept
		w.accept = 0
		return n, w.err
	}
	n := len(p)
	w.accept -= n
	return n, nil
}

// shortWriter takes at most short bytes of every write, and reports success.
type shortWriter struct{ short int }

func (w *shortWriter) Write(p []byte) (int, error) {
	return min(len(p), w.short), nil
}

// TestLimitWriterKeepsTheDownstreamCount checks a partial downstream write is not lost:
// Write returns the count the downstream accepted, and verified refuses the range, so an
// op that swallows the downstream write error cannot end the caller's pipe as a clean,
// short EOF.
func TestLimitWriterKeepsTheDownstreamCount(t *testing.T) {
	diskGone := errors.New("disk gone")
	lim := &limitWriter{w: &errAfterWriter{accept: 3, err: diskGone}, limit: 10}
	n, err := lim.Write(make([]byte, 10))
	if n != 3 || !errors.Is(err, diskGone) {
		t.Errorf("Write = (%d, %v), want (3, %v)", n, err, diskGone)
	}
	if err := lim.verified("test", 0, 10); err == nil || !errors.Is(err, diskGone) {
		t.Errorf("verified() = %v, want an error wrapping %v", err, diskGone)
	}
	if errors.Is(err, io.ErrShortWrite) {
		t.Errorf("verified() = %v, a failed downstream write must not be reported as a short write", err)
	}
}

// TestLimitWriterFlagsAShortWrite checks a downstream that takes fewer bytes than offered
// and reports success — an io.Writer contract violation — is not taken for a delivery.
func TestLimitWriterFlagsAShortWrite(t *testing.T) {
	lim := &limitWriter{w: &shortWriter{short: 2}, limit: 10}
	n, err := lim.Write(make([]byte, 10))
	if n != 2 || !errors.Is(err, io.ErrShortWrite) {
		t.Errorf("Write = (%d, %v), want (2, %v)", n, err, io.ErrShortWrite)
	}
	if err := lim.verified("test", 0, 10); err == nil {
		t.Error("verified() = nil, want an error for the undelivered bytes")
	}
}

// TestLimitWriterFlagsAnOverWrite checks an op that offered past the range and swallowed
// the refusal is still caught: the over flag and the offered count refuse the range even
// though the op returned nil.
func TestLimitWriterFlagsAnOverWrite(t *testing.T) {
	lim := &limitWriter{w: io.Discard, limit: 10}
	n, err := lim.Write(make([]byte, 15))
	if n != 10 || err == nil || !strings.Contains(err.Error(), "past the 10-byte range") {
		t.Errorf("Write = (%d, %v), want (10, a past-the-range refusal)", n, err)
	}
	if !lim.over || lim.got != 15 || lim.fwd != 10 {
		t.Errorf("counts: over=%v got=%d fwd=%d, want over=true got=15 fwd=10", lim.over, lim.got, lim.fwd)
	}
	if err := lim.verified("test", 0, 10); err == nil || !strings.Contains(err.Error(), "wrote past the 10-byte range") {
		t.Errorf("verified() = %v, want a wrote-past-the-range error", err)
	}
	// Bytes offered after the range ran out are refused too, and still count.
	if n, err := lim.Write(make([]byte, 3)); n != 0 || err == nil {
		t.Errorf("second Write = (%d, %v), want (0, a refusal)", n, err)
	}
	if err := lim.verified("test", 0, 10); err == nil {
		t.Error("verified() = nil, want the over flag to still refuse the range")
	}
}

// TestLimitWriterKeepsTheErrorAcrossALaterWrite checks a downstream write error is
// remembered: an op that swallows it and keeps writing to a writer that accepts the later
// bytes must still fail verified, not be taken for a range delivered whole.
func TestLimitWriterKeepsTheErrorAcrossALaterWrite(t *testing.T) {
	diskGone := errors.New("disk gone")
	lim := &limitWriter{w: &flakyWriter{accept: 4, err: diskGone}, limit: 10}
	if n, err := lim.Write(make([]byte, 10)); n != 4 || !errors.Is(err, diskGone) {
		t.Fatalf("first Write = (%d, %v), want (4, %v)", n, err, diskGone)
	}
	// A later write the flaky writer accepts in full: fwd reaches the limit, so only the
	// remembered error can refuse the range.
	if n, err := lim.Write(make([]byte, 6)); n != 6 || err != nil {
		t.Fatalf("second Write = (%d, %v), want (6, nil)", n, err)
	}
	if err := lim.verified("test", 0, 10); err == nil || !errors.Is(err, diskGone) {
		t.Errorf("verified() = %v, want the remembered %v", err, diskGone)
	}
}

// flakyWriter accepts the first accept bytes of its first write and fails it with err;
// later writes succeed in full, as a writer whose error is not sticky would.
type flakyWriter struct {
	accept int
	err    error
	failed bool
}

func (w *flakyWriter) Write(p []byte) (int, error) {
	if !w.failed {
		w.failed = true
		return w.accept, w.err
	}
	return len(p), nil
}

// TestLimitWriterVerifiedWhenDeliveredWhole checks the counts do not refuse a range that
// was offered and delivered whole.
func TestLimitWriterVerifiedWhenDeliveredWhole(t *testing.T) {
	lim := &limitWriter{w: io.Discard, limit: 10}
	if n, err := lim.Write(make([]byte, 4)); n != 4 || err != nil {
		t.Fatalf("Write = (%d, %v), want (4, nil)", n, err)
	}
	if n, err := lim.Write(make([]byte, 6)); n != 6 || err != nil {
		t.Fatalf("Write = (%d, %v), want (6, nil)", n, err)
	}
	if err := lim.verified("test", 5, 10); err != nil {
		t.Errorf("verified() = %v, want nil", err)
	}
}
