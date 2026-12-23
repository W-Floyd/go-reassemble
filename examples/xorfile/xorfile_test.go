package xorfile

import (
	"bytes"
	"encoding/json"
	"flag"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/optest"
)

var update = flag.Bool("update-fixtures", false, "record a case for an op version that has none, and lock it")

// The released op builds what it did when its fixture was recorded.
func TestOp(t *testing.T) {
	reg := reassemble.NewRegistry()
	if err := Register(reg); err != nil {
		t.Fatal(err)
	}
	content := bytes.Repeat([]byte("an example's content\n"), 5000)
	src := optest.Generated(content)
	if *update {
		h := reassemble.DefaultHash.Sum(content)
		r := &reassemble.Recipe{Schema: reassemble.SchemaVersion, Op: ID.String(), Params: json.RawMessage("{}"),
			Target: reassemble.Target{Size: int64(len(content) + len(magic))}, Inputs: []reassemble.InputSpec{reassemble.RefTo(h, int64(len(content)))}}
		if err := optest.WriteFixture(reg, "testdata/ops", "text", r, [][]byte{content}, src); err != nil {
			t.Fatal(err)
		}
	}
	optest.Lock(t, reg, "testdata/ops", "ops.lock", *update)
	optest.Golden(t, reg, "testdata/ops", src)
}
