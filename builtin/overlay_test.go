package builtin

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"math/rand/v2"
	"path/filepath"
	"slices"
	"sync"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// overlayPart is raw's bytes from from to to as a part of it split to be flashed, its zero
// blocks left out within.
func overlayPart(raw []byte, from, to int) []byte {
	const bs = 4096
	le := binary.LittleEndian
	p := makeSparse(raw[from:to])
	body, chunks := p[28:], le.Uint32(p[20:])
	skip := func(n int) []byte {
		if n == 0 {
			return nil
		}
		chunks++
		b := le.AppendUint32(le.AppendUint32([]byte{0xc3, 0xca, 0, 0}, uint32(n/bs)), 12)
		return b
	}
	before, after := skip(from), skip(len(raw)-to)
	h := bytes.Clone(p[:28])
	le.PutUint32(h[16:], uint32(len(raw)/bs))
	le.PutUint32(h[20:], chunks)
	return slices.Concat(h, before, body, after)
}

// TestOverlayStoredSpans: spans stored already, as ranges of the file they were joined into, are
// read from the parts that hold them, not built again, to join them into another file.
func TestOverlayStoredSpans(t *testing.T) {
	const mib = 1 << 20
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	large := make([]byte, 6*mib)
	rand.NewChaCha8([32]byte{1}).Read(large)
	raw := makeExt4(t, append(corpus(1), file{"large", large}), "8M", "-t", "ext4", "-O", "^has_journal", "-b", "4096")
	raw2 := bytes.Clone(raw)
	raw2[7*mib] ^= 1 // in the last part
	parts := func(raw []byte, sum byte) (fs []file) {
		ats := []int{0, 2 * mib, 4 * mib, 6 * mib, 8 * mib}
		for i := range len(ats) - 1 {
			p := overlayPart(raw, ats[i], ats[i+1])
			p[24] = sum // the image's checksum, which nothing checks: no part is stored already
			fs = append(fs, file{fmt.Sprintf("system.img_sparsechunk.%d", i), p})
		}
		return fs
	}
	for _, tt := range []struct {
		name string
		pin  int64 // of scratch space
		held bool
	}{
		{"held", 1 << 30, true},
		{"no room to hold them", 0, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			var mu sync.Mutex
			started := map[string]int{}
			// Without proofs, which are builds of what is stored.
			a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf), reassemble.WithIngestProofs(false), reassemble.WithAliasPin(tt.pin), reassemble.WithProgressMin(1), reassemble.WithObserver(func(e reassemble.Event) {
				if e, ok := e.(reassemble.TaskStarted); ok {
					mu.Lock()
					started[e.Status.Kind+" "+e.Status.Name]++
					mu.Unlock()
				}
			}))
			if _, err := a.Ingest(ctx, bytes.NewReader(makeZip(parts(raw, 1), zip.Store)), reassemble.Hint{Path: "1.zip"}); err != nil {
				t.Fatal(err)
			}
			clear(started)
			z := makeZip(parts(raw2, 2), zip.Store)
			d, err := a.Ingest(ctx, bytes.NewReader(z), reassemble.Hint{Path: "2.zip"})
			if err != nil {
				t.Fatal(err)
			}
			if n := started["build blockmap@1"]; (n == 0) != tt.held {
				t.Errorf("%d builds of the image, want none: %v", n, tt.held)
			}
			for _, want := range [][]byte{raw, raw2, z} {
				var got bytes.Buffer
				if err := a.Build(ctx, reassemble.DefaultHash.Sum(want), &got); err != nil || !bytes.Equal(got.Bytes(), want) {
					t.Errorf("%d bytes do not build: %v", len(want), err)
				}
			}
			if d.Size != int64(len(z)) {
				t.Errorf("%d bytes, want %d", d.Size, len(z))
			}
			if n := a.Status().AliasPinned; n != 0 {
				t.Errorf("%d bytes of scratch space still pinned", n)
			}
		})
	}
}

// TestOverlay: the spans of the parts one container holds are laid out as their file, if they are
// all there and something decomposes it, by its ingest, or else by a rescan. All that was ingested still builds.
func TestOverlay(t *testing.T) {
	const mib = 1 << 20
	random := func(seed byte, n int) []byte {
		b := make([]byte, n)
		rand.NewChaCha8([32]byte{seed}).Read(b)
		return b
	}
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	// Its large file has blocks in every part.
	raw := makeExt4(t, append(corpus(1), file{"large", random(1, 6*mib+mib/4)}), "8M", "-t", "ext4", "-O", "^has_journal", "-b", "4096")
	raw2 := makeExt4(t, []file{{"large", random(2, 3*mib)}}, "8M", "-t", "ext4", "-O", "^has_journal", "-b", "4096")
	copy(raw2[8*mib-4096:], random(4, 4096)) // the last part's span is this alone, after a gap
	noise := random(3, 8*mib)
	parts := func(raw []byte, ats ...int) []file {
		var fs []file
		for i := range len(ats) - 1 {
			fs = append(fs, file{fmt.Sprintf("img/system.img_sparsechunk.%d", i), overlayPart(raw, ats[i], ats[i+1])})
		}
		return fs
	}
	set := parts(raw, 0, 2*mib, 3*mib, 6*mib, 8*mib)
	swapped := slices.Clone(set)
	swapped[1].data, swapped[2].data = set[2].data, set[1].data
	other := slices.Clone(set)
	other[2].data = overlayPart(append(bytes.Clone(raw), make([]byte, mib)...), 3*mib, 6*mib)
	renamed := slices.Clone(set)
	renamed[3].name = "img/system.img_sparsechunk.4"
	overlap := slices.Clone(set)
	overlap[2].data = overlayPart(raw, 2*mib, 6*mib)
	for _, tt := range []struct {
		name  string
		tars  [][]file
		zips  [][]file
		loose []file
		want  [][]byte
	}{
		{name: "in a tar", tars: [][]file{set}, want: [][]byte{raw}},
		{name: "deflated in a zip", zips: [][]file{set}, want: [][]byte{raw}},
		{name: "a gap between two", tars: [][]file{parts(raw2, 0, 2*mib, 4*mib, 8*mib)}, want: [][]byte{raw2}},
		{name: "two releases of one name", tars: [][]file{set, parts(raw2, 0, 2*mib, 4*mib, 8*mib)}, want: [][]byte{raw, raw2}},
		{name: "one set in two containers", tars: [][]file{set}, zips: [][]file{set}, want: [][]byte{raw}},

		{name: "loose", loose: set},
		{name: "a middle part missing", tars: [][]file{{set[0], set[2], set[3]}}},
		{name: "a number missing", tars: [][]file{renamed}},
		{name: "the first part missing", tars: [][]file{set[1:]}},
		{name: "one part", tars: [][]file{set[:1]}},
		{name: "parts in another order", tars: [][]file{swapped}},
		{name: "a part of a larger file", tars: [][]file{other}},
		{name: "one over another", tars: [][]file{overlap}},
		{name: "two parts of a number", tars: [][]file{append(slices.Clone(set), file{set[1].name, set[2].data})}},
		{name: "a part that is no part", tars: [][]file{{set[0], {set[1].name, []byte("text")}, set[2], set[3]}}},
		{name: "parts over two containers", tars: [][]file{set[:2], set[2:]}},
		{name: "no format's", tars: [][]file{parts(noise, 0, 2*mib, 8*mib)}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			reg := Registry()
			fs, err := fsstore.Init(filepath.Join(t.TempDir(), "s"))
			if err != nil {
				t.Fatal(err)
			}
			defer fs.Close()
			later, err := fsstore.Init(filepath.Join(t.TempDir(), "l"))
			if err != nil {
				t.Fatal(err)
			}
			defer later.Close()
			for _, st := range []reassemble.Store{memstore.New(), fs, later} {
				var mu sync.Mutex
				var looked []string // at what parts, and how many
				a := newArchive(t, st, reg, reassemble.WithLog(t.Logf), reassemble.WithObserver(func(e reassemble.Event) {
					if e, ok := e.(reassemble.TaskEnded); ok && e.Status.Kind == "finding" {
						mu.Lock()
						defer mu.Unlock()
						looked = append(looked, fmt.Sprint(e.Status.Name, " ", e.Status.Done, "/", e.Status.Total))
					}
				}))
				if st == later { // by a rescan, what was ingested having been left as it was
					a = newArchive(t, st, reg, reassemble.WithEffort(reassemble.EffortStore))
				}
				views := func() map[reassemble.Hash]string {
					joined := map[reassemble.Hash]string{}
					if err := st.ViewRows(func(v reassemble.View) error {
						if v.By == "join@1" {
							joined[v.ID] = v.Name
						}
						return nil
					}); err != nil {
						t.Fatal(err)
					}
					return joined
				}
				id := func(b []byte) reassemble.Hash { return reassemble.DefaultHash.Sum(b) }
				all := map[reassemble.Hash][]byte{}
				ingest := func(name string, b []byte) {
					d, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: name})
					if err != nil {
						t.Fatal(err)
					}
					if err := st.SetRef(d.ID.String()[:8]+"/"+name, d.ID); err != nil {
						t.Fatal(err)
					}
					all[d.ID] = b
				}
				for _, fs := range tt.tars {
					ingest("p.tar", makeTar(fs))
				}
				for _, fs := range tt.zips {
					ingest("p.zip", makeZip(fs, zip.Deflate))
				}
				for _, f := range tt.loose {
					ingest(f.name, f.data)
				}
				atIngest, byRescan := len(tt.want), 0
				if st == later {
					atIngest, byRescan = 0, len(tt.want)
					a = newArchive(t, st, reg, reassemble.WithLog(t.Logf))
				}
				if tt.want != nil && st != later {
					first := slices.Concat(tt.tars, tt.zips)[0]
					if want := fmt.Sprintf("img/system.img_sparsechunk %d/%[1]d", len(first)); !slices.Contains(looked, want) {
						t.Errorf("the ingest is shown to look at %q, not %q", looked, want)
					}
				}
				if n := len(views()); n != atIngest {
					t.Errorf("%d joined at ingest, want %d", n, atIngest)
				}
				rep, err := a.Rescan(ctx)
				if err != nil || rep.Joined != byRescan || st != later && rep.Tried+rep.Revised != 0 {
					t.Fatalf("rescan: %+v, %v; want %d joined, and nothing else to do but of what was not analyzed", rep, err, byRescan)
				}
				if owed, err := a.Untried(); err != nil || owed {
					t.Errorf("a rescan is owed after one: %v, %v", owed, err)
				}
				// Joined before anything looked into it, by a rescan as by an ingest.
				if err := st.ViewRows(func(v reassemble.View) error {
					if tried, err := st.Tried(v.Of, ""); v.By == "join@1" && (err != nil || !slices.Equal(tried, []string{reassemble.TriedRaw})) {
						t.Errorf("the first span was analyzed: tried %q, %v", tried, err)
					}
					return nil
				}); err != nil {
					t.Fatal(err)
				}
				if rep, err := newArchive(t, st, reg).Rescan(ctx); err != nil || rep.Joined+rep.Tried+rep.Revised != 0 {
					t.Errorf("rescan again: %+v, %v; want nothing done", rep, err)
				}
				if err := a.ReleasePins(); err != nil {
					t.Fatal(err)
				}
				if _, err := a.GC(ctx, reassemble.GCOptions{PruneRecipes: true}); err != nil {
					t.Fatal(err)
				}
				joined := views()
				if len(joined) != len(tt.want) {
					t.Errorf("%d joined files are views, want %d", len(joined), len(tt.want))
				}
				for _, w := range tt.want {
					if joined[id(w)] != "system.img" {
						t.Errorf("joined %v, not system.img of %s", joined, id(w))
					}
					if l, err := st.(reassemble.MemberLister).MembersIn(ctx, id(w), ""); err != nil || l.Analyzer != "ext4@5" {
						t.Errorf("lists %+v, %v", l, err)
					}
					all[id(w)] = w
				}
				b := newArchive(t, st, reg)
				for h, want := range all {
					var got bytes.Buffer
					if err := b.Build(ctx, h, &got); err != nil || !bytes.Equal(got.Bytes(), want) {
						t.Errorf("%s of %d bytes does not build: %v", h, len(want), err)
					}
				}
				// Joined, no span is kept beside the file it is of.
				if err := st.Blobs(func(h reassemble.Hash, size int64) error {
					if len(tt.want) > 0 && size >= mib {
						var got bytes.Buffer
						if err := b.Build(ctx, h, &got); err != nil {
							return err
						}
						for _, w := range tt.want {
							if bytes.Contains(w, got.Bytes()) {
								t.Errorf("a span of %d bytes is still a blob", size)
							}
						}
					}
					return nil
				}); err != nil {
					t.Error(err)
				}
			}
		})
	}
}

// TestOverlayPacked: a file of the image that pack made a delta of a span holds no span back: it is
// stored whole, if that is less than what goes, as the image is joined or, joined before, after.
func TestOverlayPacked(t *testing.T) {
	const mib = 1 << 20
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	large := make([]byte, 3*mib)
	rand.NewChaCha8([32]byte{5}).Read(large)
	rest := make([]byte, 3*mib)
	rand.NewChaCha8([32]byte{6}).Read(rest)
	raw := makeExt4(t, []file{{"large", large}, {"rest", rest}}, "8M", "-t", "ext4", "-O", "^has_journal", "-b", "4096")
	var fs []file
	for i, ats := 0, []int{0, 4 * mib, 6 * mib, 8 * mib}; i < len(ats)-1; i++ {
		fs = append(fs, file{fmt.Sprintf("system.img_sparsechunk.%d", i), overlayPart(raw, ats[i], ats[i+1])})
	}
	z := makeZip(fs, zip.Store)
	id := reassemble.DefaultHash.Sum
	for _, tt := range []struct {
		name   string
		before bool // joined by an archive that let go of nothing
	}{{"as it is joined", false}, {"joined before", true}} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, Registry(), reassemble.WithLog(t.Logf), reassemble.WithEffort(reassemble.EffortStore))
			for _, b := range [][]byte{large, raw[:4*mib]} { // the first span, last: packed against, not packed
				if _, err := a.Ingest(ctx, bytes.NewReader(b), reassemble.Hint{Path: "large"}); err != nil {
					t.Fatal(err)
				}
			}
			if rep, err := a.Pack(ctx); err != nil || rep.Deltas != 1 {
				t.Fatalf("%d deltas, %v", rep.Deltas, err)
			}
			if _, err := st.BlobSize(id(large)); err == nil {
				t.Fatal("the file was not made a delta of the span")
			}
			a = newArchive(t, st, Registry(), reassemble.WithLog(t.Logf), reassemble.WithKeepBlobs(tt.before))
			if _, err := a.Ingest(ctx, bytes.NewReader(z), reassemble.Hint{Path: "1.zip"}); err != nil {
				t.Fatal(err)
			}
			if tt.before {
				a = newArchive(t, st, Registry(), reassemble.WithLog(t.Logf))
				if rep, err := a.JoinParts(ctx); err != nil || rep.Joined != 0 || rep.Trashed == 0 {
					t.Errorf("join again: %+v, %v", rep, err)
				}
			}
			for i, span := range [][]byte{raw[:4*mib], raw[4*mib : 6*mib], raw[6*mib:]} {
				if _, err := st.BlobSize(id(span)); err == nil {
					t.Errorf("span %d is still a blob", i)
				}
			}
			if _, err := st.BlobSize(id(large)); err != nil {
				t.Errorf("the file is not stored whole: %v", err)
			}
			b := newArchive(t, st, Registry())
			if _, err := b.Pack(ctx); err != nil {
				t.Fatal(err)
			}
			for _, want := range [][]byte{raw, large, raw[:4*mib], z} {
				if _, err := b.Verify(ctx, id(want), false); err != nil {
					t.Errorf("%d bytes do not build: %v", len(want), err)
				}
			}
			if rep, err := b.JoinParts(ctx); err != nil || rep.Joined != 0 || rep.Trashed != 0 {
				t.Errorf("and again: %+v, %v; want nothing done", rep, err)
			}
		})
	}
}

// TestOverlayNewAnalyzer: an analyzer new since the parts were joined is offered the files found in
// what they make, not the parts, whether or not they had been tried as files of their own before.
func TestOverlayNewAnalyzer(t *testing.T) {
	const mib = 1 << 20
	if mke2fs() == "" {
		t.Skip("no mke2fs")
	}
	large := make([]byte, 6*mib)
	r := rand.New(rand.NewPCG(1, 2))
	for i := range large {
		large[i] = 'a' + byte(r.IntN(16))
	}
	key := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: large[:300]})
	for at := mib / 2; at < len(large); at += mib { // for carve to find, in every part
		copy(large[at:], key)
	}
	raw := makeExt4(t, []file{{"large", large}}, "8M", "-t", "ext4", "-O", "^has_journal", "-b", "4096")
	var parts []file
	for i := range 4 {
		parts = append(parts, file{fmt.Sprintf("system.img_sparsechunk.%d", i), overlayPart(raw, 2*i*mib, 2*(i+1)*mib)})
	}
	z := makeZip(parts, zip.Store)
	before := reassemble.NewRegistry()
	for _, op := range Registry().Ops() {
		if err := before.RegisterOp(op); err != nil {
			t.Fatal(err)
		}
	}
	for i, an := range Registry().Analyzers() {
		if an.ID().Name != "carve" {
			if err := before.RegisterAnalyzer(an, -i); err != nil {
				t.Fatal(err)
			}
		}
	}
	for _, tt := range []struct {
		name  string
		alone bool // the parts ingested first by themselves
	}{{"joined as ingested", false}, {"tried before", true}} {
		t.Run(tt.name, func(t *testing.T) {
			ctx := context.Background()
			st := memstore.New()
			a := newArchive(t, st, before)
			if tt.alone {
				for _, p := range parts {
					if _, err := a.Ingest(ctx, bytes.NewReader(p.data), reassemble.Hint{Path: p.name}); err != nil {
						t.Fatal(err)
					}
				}
			}
			if _, err := a.Ingest(ctx, bytes.NewReader(z), reassemble.Hint{Path: "1.zip"}); err != nil {
				t.Fatal(err)
			}
			a = newArchive(t, st, Registry())
			if _, err := a.Rescan(ctx); err != nil {
				t.Fatal(err)
			}
			joined := 0
			carved := map[reassemble.Hash]bool{}
			if err := st.AllRecipes(func(r *reassemble.Recipe) error {
				switch {
				case r.Meta != nil && r.Meta.Analyzer == "join-part":
					joined++
				case r.Meta != nil && r.Meta.Analyzer == "carve@1":
					carved[r.Target.ID] = true
				}
				return nil
			}); err != nil {
				t.Fatal(err)
			}
			if joined != 4 {
				t.Errorf("%d parts joined, want 4", joined)
			}
			if len(carved) != 1 || !carved[reassemble.DefaultHash.Sum(large)] {
				t.Errorf("%d objects carved, want the file in the image alone", len(carved))
			}
			for _, want := range [][]byte{raw, large, z} {
				if _, err := a.Verify(ctx, reassemble.DefaultHash.Sum(want), false); err != nil {
					t.Errorf("%d bytes do not build: %v", len(want), err)
				}
			}
		})
	}
}
