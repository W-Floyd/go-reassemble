package celzx

import (
	"encoding/json"
	"testing"
)

func TestCheck(t *testing.T) {
	for _, tt := range []struct {
		name, params string
		inputs       []int64
		size         int64
		ok           bool
	}{
		{"good", `{}`, []int64{10, 5}, 30, true},
		{"largest", `{}`, []int64{16777215, 16777215}, 16777215, true},
		{"no record", `{}`, []int64{10}, 30, false},
		{"three inputs", `{}`, []int64{10, 5, 5}, 30, false},
		{"no text", `{}`, []int64{0, 5}, 30, false},
		{"text too long", `{}`, []int64{16777216, 5}, 30, false},
		{"record too long", `{}`, []int64{10, 16777216}, 30, false},
		{"output too long", `{}`, []int64{10, 5}, 16777216, false},
		{"no output", `{}`, []int64{10, 5}, 0, false},
		{"a param", `{"window":1}`, []int64{10, 5}, 30, false},
	} {
		if err := (Op{}).Check(json.RawMessage(tt.params), tt.inputs, tt.size); (err == nil) != tt.ok {
			t.Errorf("%s: %v", tt.name, err)
		}
	}
}
