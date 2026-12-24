package reassemble_test

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"sync"
	"testing"
	"time"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
)

// uncommitted is a Store whose batches fail as they commit, once fail is set.
type uncommitted struct {
	reassemble.Store
	fail bool
}

var errCommit = errors.New("disk full")

func (s *uncommitted) Batch(fn func() error) error {
	return s.Store.(reassemble.Batcher).Batch(func() error {
		if err := fn(); err != nil || !s.fail {
			return err
		}
		return errCommit
	})
}

// TestAliased has each alias pass report an object once its aliases are committed, if they
// were taken from all that the store builds it from.
func TestAliased(t *testing.T) {
	const mib = 1 << 20
	defer reassemble.SetAliasCheckpoint(mib, time.Hour)()
	body := slices.Concat([]byte("OBJ head"), planNoise(7, 3*mib))
	size := int64(len(body))
	wrong := bytes.Clone(body)
	wrong[2*mib] ^= 1
	kinds := []reassemble.DigestKind{reassemble.KindMD5, reassemble.KindSHA1}
	type passes = []string
	all := passes{"Aliases", "AliasesFrom", "AliasesOf"}
	stop := int64(mib + 77)

	for _, tt := range []struct {
		name   string
		how    string // blob, flipped, synthetic, recipe, or a provisional one: right (its blob kept) or wrong
		passes passes // the last to run; none before it but with stop
		have   []reassemble.DigestKind
		known  []byte // given to the last pass
		// stopFrom: an earlier AliasesOf canceled at stop, reading the store or known bytes
		stopFrom string
		held     string // bytes an ingest holds meanwhile: of the object, or of what it is built from
		failing  bool
		wantErr  bool
		want     []reassemble.Aliased // of the object
	}{
		{name: "blob", how: "blob", passes: all, want: []reassemble.Aliased{{Added: 2}}},
		{name: "recipe", how: "recipe", passes: all, want: []reassemble.Aliased{{Added: 2}}},
		{name: "has one kind", how: "recipe", passes: all, have: kinds[:1], want: []reassemble.Aliased{{Added: 1}}},
		{name: "has every kind", how: "blob", passes: all, have: kinds},
		{name: "synthetic", how: "synthetic", passes: all},
		{name: "flipped byte", how: "flipped", passes: all, wantErr: true},
		{name: "commit fails", how: "blob", passes: all, failing: true, wantErr: true},
		{name: "known", how: "recipe", passes: all[1:], known: body},
		{name: "known, but wrong", how: "recipe", passes: all[1:], known: wrong, want: []reassemble.Aliased{{Added: 2}}},
		{name: "resumed", how: "recipe", passes: all, stopFrom: "store", want: []reassemble.Aliased{{Added: 2, From: stop}}},
		{name: "resumed after known", how: "recipe", passes: all, stopFrom: "known"},
		{name: "resumed in known", how: "recipe", passes: all[1:], stopFrom: "store", known: body},
		{name: "held", how: "blob", passes: all, held: "object"},
		{name: "input held", how: "recipe", passes: all, held: "input"},
		{name: "another held", how: "recipe", passes: all, held: "another", want: []reassemble.Aliased{{Added: 2}}},
		{name: "proven", how: "right", passes: append(all, "Prove"), want: []reassemble.Aliased{{Added: 2}}},
		{name: "proven, has every kind", how: "right", passes: append(all, "Prove"), have: kinds},
		{name: "proven, blob kept", how: "right, kept", passes: all},
		{name: "disproven", how: "wrong", passes: append(all, "Prove"), want: []reassemble.Aliased{{Added: 2}}},
		{name: "disproven, known", how: "wrong", passes: all[2:], known: body},
	} {
		for _, pass := range tt.passes {
			t.Run(tt.name+"/"+pass, func(t *testing.T) {
				ctx := context.Background()
				fs, err := fsstore.InitWith(t.TempDir(), fsstore.Settings{Aliases: kinds, OptionalAliases: []reassemble.DigestKind{}})
				if err != nil {
					t.Fatal(err)
				}
				defer fs.Close()
				st := reassemble.Store(fs)
				if tt.failing {
					st = &uncommitted{Store: fs}
				}
				op := &rangedHaltOp{haltOp{name: "ranged"}}
				reg := reassemble.NewRegistry()
				for _, o := range []reassemble.Op{op, splice.Op{}} {
					if err := reg.RegisterOp(o); err != nil {
						t.Fatal(err)
					}
				}
				if err := reg.RegisterAnalyzer(proposeAna{func(_ reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
					held := emit.HoldForProof(size)
					from := body
					if tt.how == "wrong" {
						from = wrong
					}
					rest, err := emit.Child(bytes.NewReader(from[8:]), reassemble.Hint{})
					if err != nil {
						return nil, err
					}
					head, err := emit.Data(body[:8])
					return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: []splice.Segment{{0, 0, 8}, {1, 0, size - 8}}},
						Inputs: []reassemble.InputSpec{head, rest}, Provisional: held}, err
				}}, 0); err != nil {
					t.Fatal(err)
				}
				var mu sync.Mutex
				var got []reassemble.Aliased
				h := st.Identity().Sum(body)
				a := newArchive(t, st, reg, reassemble.WithIngestAliases(false), reassemble.WithIngestProofs(false), reassemble.WithProofHold(8*mib),
					reassemble.WithKeepBlobs(tt.how == "right, kept"), reassemble.WithObserver(func(e reassemble.Event) {
						e2, ok := e.(reassemble.Aliased)
						if !ok || e2.ID != h {
							return
						}
						if as, err := fs.Aliases(h); err != nil || len(as) != len(kinds) {
							t.Errorf("sent with %d aliases committed, %v", len(as), err)
						}
						mu.Lock()
						defer mu.Unlock()
						got = append(got, e2)
					}))

				in := h
				switch tt.how {
				case "blob", "synthetic":
					putBlob(t, st, body)
				case "flipped":
					f, err := st.CreateTemp()
					if err != nil {
						t.Fatal(err)
					}
					if _, err := f.Write(wrong); err != nil {
						t.Fatal(err)
					}
					if err := st.AdoptBlob(f, st.Identity().Digests(body)); err != nil {
						t.Fatal(err)
					}
				case "recipe":
					d := putBlob(t, st, append(bytes.Clone(body), 0))
					in = d.ID
					if _, err := st.PutRecipe(&reassemble.Recipe{Schema: reassemble.SchemaVersion, Target: reassemble.TargetOf(st.Identity().Digests(body)), Op: "ranged@1",
						Params: json.RawMessage("{}"), Inputs: []reassemble.InputSpec{reassemble.RefTo(d.ID, d.Size)}}); err != nil {
						t.Fatal(err)
					}
				default:
					if _, err := a.Ingest(ctx, bytes.NewReader(body), reassemble.Hint{}); err != nil {
						t.Fatal(err)
					}
				}
				if tt.how == "synthetic" {
					if err := st.AddNote("reassemble:synthetic", []string{h.String()}); err != nil {
						t.Fatal(err)
					}
				}
				hs := []reassemble.Hash{h}
				if tt.have != nil {
					if err := fs.AddAliases(h, size, aliasesOf(t, st.Identity(), body, tt.have)); err != nil {
						t.Fatal(err)
					}
				}
				if tt.stopFrom != "" {
					cctx, cancel := context.WithCancel(ctx)
					var known map[reassemble.Hash]io.ReaderAt
					if tt.stopFrom == "known" {
						known = map[reassemble.Hash]io.ReaderAt{h: &haltReader{r: bytes.NewReader(body), haltAt: stop, at: cancel}}
					} else {
						op.haltAt, op.at = stop, cancel
					}
					if _, err := a.AliasesOf(cctx, hs, kinds, known); !errors.Is(err, context.Canceled) {
						t.Fatalf("not stopped: %v", err)
					}
					op.at = nil
					if len(got) != 0 {
						t.Fatalf("stopped, yet sent %+v", got)
					}
				}
				switch tt.held {
				case "object":
					defer a.HoldBytes(h, bytes.NewReader(body), size)()
				case "input":
					defer a.HoldBytes(in, bytes.NewReader(append(bytes.Clone(body), 0)), size+1)()
				case "another":
					defer a.HoldBytes(reassemble.Hash{1}, bytes.NewReader(nil), 0)()
				}
				if u, ok := st.(*uncommitted); ok {
					u.fail = true
				}
				var known map[reassemble.Hash]io.ReaderAt
				if tt.known != nil {
					known = map[reassemble.Hash]io.ReaderAt{h: bytes.NewReader(tt.known)}
				}

				start := time.Now()
				switch pass {
				case "Aliases":
					_, err = a.Aliases(ctx)
				case "AliasesFrom":
					_, err = a.AliasesFrom(ctx, hs, known)
				case "AliasesOf":
					_, err = a.AliasesOf(ctx, hs, kinds, known)
				case "Prove":
					_, err = a.Prove(ctx)
				}
				if (err != nil) != tt.wantErr {
					t.Fatalf("%v, want an error: %v", err, tt.wantErr)
				}
				if as, err := fs.Aliases(h); err != nil || len(as) != len(kinds) && !tt.wantErr && tt.how != "synthetic" {
					t.Errorf("%d aliases, %v", len(as), err)
				}
				for i := range got {
					if e := &got[i]; e.Size != size || e.Time.Before(start) || e.Time.After(time.Now()) {
						t.Errorf("sent %+v", *e)
					}
					got[i] = reassemble.Aliased{Added: got[i].Added, From: got[i].From}
				}
				if !slices.Equal(got, tt.want) {
					t.Errorf("sent %+v, want %+v", got, tt.want)
				}
			})
		}
	}
}
