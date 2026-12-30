package reassemble

import (
	"context"
	"errors"
	"io"
	"testing"
)

// spans is an Overlayer that counts what it is asked, and fails of what is called "bad".
type spans struct {
	Analyzer
	asked int
}

func (s *spans) Overlay(_ io.ReaderAt, size int64, name string) (Overlay, error) {
	if s.asked++; name == "bad" {
		return Overlay{}, errors.New("not now")
	}
	return Overlay{Name: name, At: 7, Whole: size}, nil
}

func TestOverlayOf(t *testing.T) {
	a := &Archive{archive: &archive{overlays: lru{max: maxOverlays}}}
	an := &spans{}
	for _, tt := range []struct {
		what  string
		key   string
		part  Digests
		name  string
		asked int
		want  Overlay
	}{
		{"first", "s@1", Digests{ID: Hash{1}, Size: 10}, "a.0", 1, Overlay{"a.0", 7, 10}},
		{"in another container", "s@1", Digests{ID: Hash{1}, Size: 10}, "a.0", 1, Overlay{"a.0", 7, 10}},
		{"by another name", "s@1", Digests{ID: Hash{1}, Size: 10}, "b.0", 2, Overlay{"b.0", 7, 10}},
		{"another part of the name", "s@1", Digests{ID: Hash{2}, Size: 20}, "a.0", 3, Overlay{"a.0", 7, 20}},
		{"another version", "s@2", Digests{ID: Hash{1}, Size: 10}, "a.0", 4, Overlay{"a.0", 7, 10}},
		{"failed", "s@1", Digests{ID: Hash{1}, Size: 10}, "bad", 5, Overlay{}},
		{"failed, asked again", "s@1", Digests{ID: Hash{1}, Size: 10}, "bad", 6, Overlay{}},
	} {
		got, err := a.overlayOf(context.Background(), analyzers{list: []Analyzer{an}, keys: []string{tt.key}}, 0, tt.part, tt.name)
		if got != tt.want || (err != nil) != (tt.name == "bad") || an.asked != tt.asked {
			t.Errorf("%s: %+v, %v, asked %d times, want %+v, %d", tt.what, got, err, an.asked, tt.want, tt.asked)
		}
	}
}
