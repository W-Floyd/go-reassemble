package adpcm5_test

import (
	"encoding/json"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/adpcm5"
	"github.com/W-Floyd/go-reassemble/ops/adpcm5wav"
)

// TestCheck is of both ops: one's output is the other's input.
func TestCheck(t *testing.T) {
	enc, dec := adpcm5.Op{}, adpcm5wav.Op{}
	for _, tt := range []struct {
		name   string
		op     reassemble.Op
		params string
		inputs []int64
		size   int64
		ok     bool
	}{
		{"two frames", enc, `{}`, []int64{44 + 512, 9}, 166, true},
		{"params", enc, `{"rate":1}`, []int64{44 + 512, 9}, 166, false},
		{"no notes", enc, `{}`, []int64{44 + 512}, 166, false},
		{"part of a frame", enc, `{}`, []int64{44 + 512, 9}, 165, false},
		{"nothing", enc, `{}`, []int64{44, 0}, 0, false},
		{"a WAV of another length", enc, `{}`, []int64{44 + 510, 9}, 166, false},
		{"notes too large", enc, `{}`, []int64{44 + 512, 1 << 40}, 166, false},
		{"codes", dec, `{"rate":22050}`, []int64{5, 9}, 54, true},
		{"no rate", dec, `{}`, []int64{5, 9}, 54, false},
		{"a negative rate", dec, `{"rate":-1}`, []int64{5, 9}, 54, false},
		{"codes alone", dec, `{"rate":22050}`, []int64{5}, 54, false},
		{"codes of another length", dec, `{"rate":22050}`, []int64{5, 9}, 53, false},
		{"no codes", dec, `{"rate":22050}`, []int64{0, 9}, 44, false},
		{"past a WAV's sizes", dec, `{"rate":22050}`, []int64{1 << 31, 9}, 44 + 1<<32, false},
		{"codes' notes too large", dec, `{"rate":22050}`, []int64{5, 1 << 40}, 54, false},
	} {
		if err := tt.op.Check(json.RawMessage(tt.params), tt.inputs, tt.size); (err == nil) != tt.ok {
			t.Errorf("%s: Check = %v, want ok %v", tt.name, err, tt.ok)
		}
	}
}
