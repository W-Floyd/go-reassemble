package reassemble

import (
	"bytes"
	"encoding/json"
	"slices"
	"testing"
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
			{45, 8, RefTo(DefaultHash.Sum(a), 8), Entry{Path: "a"}},
			{56, 8, RefTo(DefaultHash.Sum(b), 8), Entry{Path: "b"}},
		}
		whole := slices.Concat(runs[0].b, a, runs[1].b, b, runs[2].b)
		dg := NewDigester(DefaultHash)
		dg.Write(whole)
		d := dg.Sum()
		segs, residue, inputs, entries := layoutSplice(runs, ins)
		inputs = append([]InputSpec{{Data: residue}}, inputs...)
		rec := &Recipe{Schema: SchemaVersion, Target: TargetOf(d), Op: spliceID.String(), Inputs: inputs, Meta: &Meta{Entries: entries}}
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
// (an ingest's hash pass).
func TestStreamProgressFrontier(t *testing.T) {
	for _, tt := range []struct {
		name  string
		reads [][2]int64 // off, n; {-1, 0} arms
		want  int64
	}{
		{"in order", [][2]int64{{-1, 0}, {0, 10}, {10, 10}}, 20},
		{"a peek at the end", [][2]int64{{-1, 0}, {0, 10}, {90, 10}}, 10},
		{"two passes, one ahead", [][2]int64{{-1, 0}, {0, 10}, {0, 30}, {10, 5}}, 30},
		{"before arming", [][2]int64{{0, 100}, {-1, 0}, {0, 10}}, 10},
	} {
		p := &streamProgress{total: 100}
		for _, r := range tt.reads {
			if r[0] < 0 {
				p.arm()
				continue
			}
			p.reached(r[0], r[1])
		}
		if p.frontier != tt.want {
			t.Errorf("%s: frontier %d, want %d", tt.name, p.frontier, tt.want)
		}
	}
}
