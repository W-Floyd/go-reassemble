package reassemble

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"slices"
	"testing"
	"time"
)

// TestProveSplice proves the splice a pass assembles from its spans, and refuses it once
// the spans or the recipe are corrupted.
func TestProveSplice(t *testing.T) {
	a, b := []byte("aaaaaaaa"), []byte("bbbbbbbb") // one size: swapped, only their hashes differ
	type proof struct {
		rec     *Recipe
		segs    [][3]int64
		d       Digests
		runs    []run
		members []spanHash
		residue []byte
	}
	// made is a container of its own bytes, zero runs among them, and members a and b.
	made := func() *proof {
		runs := []run{
			{0, slices.Concat([]byte("head"), make([]byte, 40), []byte("x"))},
			{53, []byte("mid")},
			{64, make([]byte, 64)},
		}
		ins := []spanInput{
			{45, 8, RefTo(DefaultHash.Sum(a), 8)},
			{56, 8, RefTo(DefaultHash.Sum(b), 8)},
		}
		whole := slices.Concat(runs[0].b, a, runs[1].b, b, runs[2].b)
		dg := NewDigester(DefaultHash)
		dg.Write(whole)
		d := dg.Sum()
		segs, residue, inputs, _ := layoutSplice(runs, ins)
		inputs = append([]InputSpec{{Data: residue}}, inputs...)
		rec := &Recipe{Schema: SchemaVersion, Target: TargetOf(d), Op: spliceID.String(), Inputs: inputs}
		return &proof{rec, segs, d, runs, []spanHash{{45, 8, DefaultHash.Sum(a)}, {56, 8, DefaultHash.Sum(b)}}, residue}
	}
	tests := []struct {
		name    string
		corrupt func(p *proof)
		ok      bool
	}{
		{"as assembled", func(*proof) {}, true},
		{"residue stored as an object", func(p *proof) { p.rec.Inputs[0] = RefTo(DefaultHash.Sum(p.residue), int64(len(p.residue))) }, true},
		{"a gap in the segments", func(p *proof) { p.segs = p.segs[:len(p.segs)-1] }, false},
		{"a gap in the spans", func(p *proof) { p.runs = slices.Delete(p.runs, 1, 2) }, false},
		{"overlapping segments", func(p *proof) { p.segs[0][2]++ }, false},
		{"overlapping spans", func(p *proof) { p.members[1].off-- }, false},
		{"a member at the wrong offset", func(p *proof) {
			i := slices.IndexFunc(p.segs, func(s [3]int64) bool { return s[0] == 1 })
			p.segs[i][1] = 1
		}, false},
		{"the wrong member's input", func(p *proof) {
			for i, s := range p.segs {
				if s[0] == 1 || s[0] == 2 {
					p.segs[i][0] = 3 - s[0]
				}
			}
		}, false},
		{"wrong residue bytes", func(p *proof) { p.rec.Inputs[0].Data[1] ^= 1 }, false},
		{"zeros where the pass read other bytes", func(p *proof) { p.runs[0].b[10] = 1 }, false},
		{"another target", func(p *proof) { p.rec.Target.ID[0] ^= 1 }, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p := made()
			tt.corrupt(p)
			params, err := json.Marshal(spliceParams{p.segs})
			if err != nil {
				t.Fatal(err)
			}
			p.rec.Params = params
			err = proveSplice(DefaultHash, p.rec, p.d, p.runs, p.members, p.residue)
			if (err == nil) != tt.ok {
				t.Errorf("proof: %v, want ok %v", err, tt.ok)
			}
		})
	}
	// What it proves, splice@1 builds: the residue, zeros and inputs in place.
	p := made()
	var got []byte
	for _, s := range p.segs {
		switch {
		case s[0] < 0:
			got = append(got, make([]byte, s[2])...)
		case s[0] == 0:
			got = append(got, p.residue[s[1]:s[1]+s[2]]...)
		default:
			got = append(got, [][]byte{a, b}[s[0]-1]...)
		}
	}
	if want := slices.Concat(p.runs[0].b, a, p.runs[1].b, b, p.runs[2].b); !bytes.Equal(got, want) {
		t.Errorf("the segments make %q, want %q", got, want)
	}
}

// A stream's progress advances only by reads or writes touching its frontier: a peek at the
// end (gzip's trailer) or a read ahead does not make it look done, nor reads before arming
// (an ingest's hash pass). How far it has ever reached survives arming again. What a task
// under it reports still to work through behind its reads (ReportBehind) is not done.
func TestStreamProgressFrontier(t *testing.T) {
	for _, tt := range []struct {
		name      string
		reads     [][2]int64 // off, n; {-1, 0} arms
		want, far int64      // frontier, and furthest
		behind    [2]int64   // done, total a subtask reports behind its reads, if total > 0
		outside   bool       // that subtask is not under the pass
		worked    int64      // if not the frontier
	}{
		{"in order", [][2]int64{{-1, 0}, {0, 10}, {10, 10}}, 20, 20, [2]int64{}, false, 0},
		{"a peek at the end", [][2]int64{{-1, 0}, {0, 10}, {90, 10}}, 10, 10, [2]int64{}, false, 0},
		{"two passes, one ahead", [][2]int64{{-1, 0}, {0, 10}, {0, 30}, {10, 5}}, 30, 30, [2]int64{}, false, 0},
		{"before arming", [][2]int64{{0, 100}, {-1, 0}, {0, 10}}, 10, 10, [2]int64{}, false, 0},
		{"armed again: furthest stays", [][2]int64{{-1, 0}, {0, 100}, {-1, 0}, {0, 10}}, 10, 100, [2]int64{}, false, 0},
		{"analysis behind its reads", [][2]int64{{-1, 0}, {0, 100}}, 100, 100, [2]int64{30, 80}, false, 50},
		{"analysis behind the frontier's start", [][2]int64{{-1, 0}, {0, 20}}, 20, 20, [2]int64{0, 80}, false, 0},
		{"analysis outside the pass", [][2]int64{{-1, 0}, {0, 100}}, 100, 100, [2]int64{30, 80}, true, 100},
	} {
		a := &Archive{archive: &archive{}}
		WithLogger(discardLog)(a)
		ctx, task := a.withTask(context.Background(), "ingest", "x", 100)
		p := &streamProgress{a: a, task: task, total: 100}
		if tt.behind[1] > 0 {
			if tt.outside {
				ctx = context.Background()
				ctx, _ = a.withTask(ctx, "ingest", "y", 0)
			}
			actx, _ := a.withTask(ctx, "analyze", "deflate@1", 0)
			ReportBehind(actx, tt.behind[0], tt.behind[1])
		} else {
			tt.worked = tt.want
		}
		for _, r := range tt.reads {
			if r[0] < 0 {
				p.arm()
				continue
			}
			p.reached(r[0], r[1])
		}
		if p.frontier != tt.want || p.furthest() != tt.far {
			t.Errorf("%s: frontier %d, furthest %d; want %d, %d", tt.name, p.frontier, p.furthest(), tt.want, tt.far)
		}
		if eta := p.eta(); (eta > 0) != (tt.worked > 0 && tt.worked < 100) {
			t.Errorf("%s: %v left, %d worked", tt.name, eta, tt.worked)
		}
		if w, _ := p.worked(); w != tt.worked {
			t.Errorf("%s: worked %d, want %d", tt.name, w, tt.worked)
		}
	}
}

// TestETA: too little done tells no pace.
func TestETA(t *testing.T) {
	a := &Archive{archive: &archive{}}
	_, task := a.withTask(context.Background(), "ingest", "x", 7_000_000_000)
	p := &streamProgress{a: a, task: task, total: 7_000_000_000}
	for _, tt := range []struct {
		done int64
		want time.Duration
	}{
		{0, 0}, {53, 0}, {7_000_000, 0}, {70_000_000, 99 * time.Minute}, {3_500_000_000, time.Minute}, {7_000_000_000, 0},
	} {
		if got := p.etaAt(tt.done, time.Now().Add(-time.Minute)); got.Round(time.Second) != tt.want {
			t.Errorf("%d done: %v left, want %v", tt.done, got, tt.want)
		}
	}
	if got := p.etaAt(3_500_000_000, time.Time{}); got != 0 {
		t.Errorf("not begun: %v left", got)
	}
}

// earlyStore is just enough of a store for an alias pool's early read: nothing stored.
type earlyStore struct{ Store }

func (earlyStore) Identity() HashAlgo                        { return HashBLAKE3 }
func (earlyStore) Heads(Hash, int64) ([]Hash, error)         { return nil, nil }
func (earlyStore) AliasKinds() ([]DigestKind, error)         { return []DigestKind{KindMD5}, nil }
func (earlyStore) OptionalAliasKinds() ([]DigestKind, error) { return nil, nil }
func (earlyStore) AddChunkTable(Hash, []byte) error          { return nil }

// What reads the top object beside ingest, the early alias read and a pending hash, reads no
// further than ingest has until released (ingest's own work ends; the digest is asked for),
// then reads the rest; either way it hashes the whole object.
func TestEarlyFollows(t *testing.T) {
	data := make([]byte, 4*passBuffer+123)
	for i := range data {
		data[i] = byte(i * 7)
	}
	want := HashBLAKE3.Digests(data)
	for _, tt := range []struct {
		name     string
		pending  bool // a pending hash, not the early alias read
		released bool // released before ingest reads past the first piece
	}{
		{"early, ingest reads on", false, false},
		{"early, ingest ends first", false, true},
		{"pending, ingest reads on", true, false},
		{"pending, asked for first", true, true},
	} {
		t.Run(tt.name, func(t *testing.T) {
			a := New(earlyStore{}, NewRegistry(), WithIngestAliases(true), WithProgressMin(0))
			top := &streamProgress{total: int64(len(data))}
			top.arm()
			top.reached(0, passBuffer)
			r := io.NewSectionReader(bytes.NewReader(data), 0, int64(len(data)))
			var waiting func() bool
			var release, wait func() (Digests, error)
			if tt.pending {
				pd := a.hashPending(context.Background(), r, int64(len(data)), "f", top)
				waiting = func() bool {
					select {
					case <-pd.done:
						return false
					default:
						return true
					}
				}
				release = pd.get
				wait = pd.get
			} else {
				p, err := a.startIdle(context.Background(), "x", nil)
				if err != nil {
					t.Fatal(err)
				}
				defer p.finish(nil, nil)
				p.gate.open() // with few cores it admits nothing before ingest's own work ends
				if err := p.early(r, top); err != nil {
					t.Fatal(err)
				}
				waiting = func() bool {
					for _, ts := range a.Tasks() {
						if ts.Kind == "alias" {
							return ts.Done <= passBuffer
						}
					}
					return false
				}
				release = func() (Digests, error) { p.ownWorkEnded(); return Digests{}, nil }
				wait = func() (Digests, error) { <-p.top.done; return p.top.d, p.top.err }
			}
			time.Sleep(20 * earlyPoll)
			if !waiting() {
				t.Error("not waiting where ingest has read to")
			}
			if tt.released {
				release()
			} else {
				top.reached(passBuffer, int64(len(data)-passBuffer))
			}
			if d, err := wait(); err != nil || d != want {
				t.Errorf("hashed %+v, %v", d, err)
			}
		})
	}
}
