package reassemble

import (
	"context"
	"time"
)

// PlanPack is pack's plan for blobs, oldest first, found at keys: which wait for each, how
// many each waits for, and what each is expected to cost with those that wait on it.
func (a *Archive) PlanPack(ctx context.Context, blobs []Hash, sizes map[Hash]int64, keys map[Hash][]string) ([][]int, []int, []time.Duration, error) {
	pk := &packer{a: a, set: a.packing(), age: map[Hash]int{}, keys: keys, byKey: map[string][]Hash{}}
	for i, h := range blobs {
		pk.age[h] = i
		for _, k := range keys[h] {
			pk.byKey[k] = append(pk.byKey[k], h)
		}
	}
	next, waits, est, err := pk.plan(ctx, blobs, sizes)
	if err != nil {
		return nil, nil, nil, err
	}
	return next, waits, est.chains(), nil
}
