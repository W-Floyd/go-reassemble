package optest

import (
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// rangeGroup is the size of the groups OpenRange checks reads against: ranges are drawn to
// start, end and cross at their edges.
const rangeGroup = 256 << 10

// RandomRanges reads ranges of object h through a's OpenRange and fails t unless each is
// exactly want's bytes there: the object's first and last bytes, ranges on and across each
// group edge, and count more at random (seeded by seed), of up to two groups. Read through
// an archive kept from one call to the next, later ranges find what earlier ones kept.
func RandomRanges(t testing.TB, a *reassemble.Archive, h reassemble.Hash, want []byte, seed uint64, count int) {
	t.Helper()
	size := int64(len(want))
	if size == 0 {
		return
	}
	rgs := [][2]int64{{0, 1}, {size - 1, 1}, {0, size}}
	for e := int64(rangeGroup); e < size; e += rangeGroup {
		rgs = append(rgs, [2]int64{e - 1, 2}, [2]int64{e, 1}, [2]int64{e - 1000, 1000}, [2]int64{max(0, e-rangeGroup/2), rangeGroup})
	}
	r := rand.New(rand.NewPCG(seed, uint64(size)))
	for range count {
		off := r.Int64N(size)
		rgs = append(rgs, [2]int64{off, 1 + r.Int64N(2*rangeGroup)})
	}
	for _, rg := range rgs {
		off, n := max(0, rg[0]), rg[1]
		if err := readRange(a, h, off, n, want); err != nil {
			t.Errorf("%s: %v", h, err)
		}
	}
}

func readRange(a *reassemble.Archive, h reassemble.Hash, off, n int64, want []byte) error {
	rc, err := a.OpenRange(context.Background(), h, off, n)
	if err != nil {
		return fmt.Errorf("range [%d, +%d): %w", off, n, err)
	}
	defer rc.Close()
	got, err := io.ReadAll(rc)
	end := min(off+n, int64(len(want)))
	if err != nil {
		return fmt.Errorf("range [%d, +%d): %w", off, n, err)
	}
	if string(got) != string(want[off:end]) {
		return fmt.Errorf("range [%d, +%d): %d bytes, not the object's", off, n, len(got))
	}
	return nil
}

// Unranged is reg with every op wrapped so that it is not Ranged: range reads through it
// build each object from its start, the fallback a Ranged op's BuildRange must agree with.
func Unranged(reg *reassemble.Registry) *reassemble.Registry {
	out := reassemble.NewRegistry()
	for _, op := range reg.Ops() {
		if err := out.RegisterOp(plainOp{op}); err != nil {
			panic(err)
		}
	}
	ans := reg.Analyzers()
	for i, an := range ans {
		if err := out.RegisterAnalyzer(an, len(ans)-i); err != nil {
			panic(err)
		}
	}
	out.SetDiffer(reg.Differ())
	return out
}

// plainOp is an op with only Op's methods: whatever else it implements is hidden.
type plainOp struct{ reassemble.Op }
