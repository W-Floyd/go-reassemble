package cdex

import (
	"encoding/json"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, tt := range []struct {
		name   string
		params string
		inputs []int64
		size   int64
		ok     bool
	}{
		{"one file", `{"at":84}`, []int64{2, 100, 5000}, 6000, true},
		{"at the end", `{"at":100}`, []int64{2, 100, 5000}, 6000, true},
		{"no files", `{"at":84}`, []int64{2, 100}, 6000, false},
		{"past the rest", `{"at":101}`, []int64{2, 100, 5000}, 6000, false},
		{"before it", `{"at":-1}`, []int64{2, 100, 5000}, 6000, false},
		{"more of the rest than there is", `{"at":84}`, []int64{2, 100, 5000}, 99, false},
		{"one input too large", `{"at":84}`, []int64{2, 100, MaxInputs + 1}, 6000, false},
		{"too much in all", `{"at":84}`, []int64{2, 100, MaxInputs / 2, MaxInputs / 2}, 6000, false},
		{"inputs whose sum wraps", `{"at":84}`, []int64{2, 100, 1<<63 - 1, 1<<63 - 1}, 6000, false},
		{"not params", `[]`, []int64{2, 100, 5000}, 6000, false},
	} {
		if err := (Op{}).Check(json.RawMessage(tt.params), tt.inputs, tt.size); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
