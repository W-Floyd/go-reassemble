package cdex

import (
	"encoding/json"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
)

func TestCheck(t *testing.T) {
	for _, tt := range []struct {
		name   string
		params string
		inputs []int64
		size   int64
		ok     bool
		op     reassemble.Op // nil: Op{}
	}{
		{"one file", `{"at":84}`, []int64{2, 100, 5000}, 6000, true, nil},
		{"at the end", `{"at":100}`, []int64{2, 100, 5000}, 6000, true, nil},
		{"no files", `{"at":84}`, []int64{2, 100}, 6000, false, nil},
		{"past the rest", `{"at":101}`, []int64{2, 100, 5000}, 6000, false, nil},
		{"before it", `{"at":-1}`, []int64{2, 100, 5000}, 6000, false, nil},
		{"more of the rest than there is", `{"at":84}`, []int64{2, 100, 5000}, 99, false, nil},
		{"one input too large", `{"at":84}`, []int64{2, 100, MaxInputs + 1}, 6000, false, nil},
		{"too much in all", `{"at":84}`, []int64{2, 100, MaxInputs / 2, MaxInputs / 2}, 6000, false, nil},
		{"inputs whose sum wraps", `{"at":84}`, []int64{2, 100, 1<<63 - 1, 1<<63 - 1}, 6000, false, nil},
		{"not params", `[]`, []int64{2, 100, 5000}, 6000, false, nil},
		{"2: one file", `{}`, []int64{2, 100, 5000}, 6000, true, Op2{}},
		{"2: no files", `{}`, []int64{2, 100}, 6000, false, Op2{}},
		{"2: more of the rest than there is", `{}`, []int64{2, 100, 5000}, 99, false, Op2{}},
		{"2: too much in all", `{}`, []int64{2, 100, MaxInputs / 2, MaxInputs / 2}, 6000, false, Op2{}},
		{"2: inputs whose sum wraps", `{}`, []int64{2, 100, 1<<63 - 1, 1<<63 - 1}, 6000, false, Op2{}},
		{"2: not params", `[]`, []int64{2, 100, 5000}, 6000, false, Op2{}},
	} {
		op := tt.op
		if op == nil {
			op = Op{}
		}
		if err := op.Check(json.RawMessage(tt.params), tt.inputs, tt.size); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
