package reassemble_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/rand/v2"
	"slices"
	"testing"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/aescbc"
	"github.com/W-Floyd/go-reassemble/ops/aesctr"
	"github.com/W-Floyd/go-reassemble/ops/splice"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// unbuilt is an op that cannot build: a recipe of it is stored only if it was proven.
type unbuilt struct{ reassemble.Op }

func (unbuilt) Build(context.Context, reassemble.Env, json.RawMessage, []reassemble.Input, int64, io.Writer) error {
	return errors.New("not built: proofs only")
}

type unbuiltLayout struct{ unbuilt }

func (u unbuiltLayout) Layout(params json.RawMessage, inputs []reassemble.Input, size int64) ([]reassemble.Segment, error) {
	return u.Op.(reassemble.Layout).Layout(params, inputs, size)
}

type unbuiltInverse struct{ unbuilt }

func (unbuiltInverse) Invertible() {}

type unbuiltFramed struct{ unbuiltInverse }

func (u unbuiltFramed) Framed(params json.RawMessage) (int64, int64, error) {
	return u.Op.(reassemble.Framed).Framed(params)
}

// proposeAna proposes what its test row makes of the object.
type proposeAna struct {
	propose func(obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error)
}

func (proposeAna) ID() reassemble.OpID { return reassemble.OpID{Name: "propose", Version: 1} }
func (proposeAna) Sniff(head []byte, _ int64, _ reassemble.Hint) bool {
	return bytes.HasPrefix(head, []byte("OBJ"))
}
func (p proposeAna) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	return p.propose(obj, emit)
}

// TestProve stores a proposal proven from where its children were read, and refuses one
// that does not lie where they were read or that its op did not derive itself; none is
// built, so a stored recipe was proven.
func TestProve(t *testing.T) {
	// The object: a header, member a, zeros, member b.
	a, b := bytes.Repeat([]byte("a"), 100), bytes.Repeat([]byte("b"), 68) // 208 bytes in all: whole AES blocks
	obj := slices.Concat([]byte("OBJ head"), a, make([]byte, 32), b)
	const aOff, zOff, bOff = 8, 108, 140
	sec := func(o reassemble.Object, off, n int64) io.Reader { return io.NewSectionReader(o, off, n) }
	spliceOf := func(emit reassemble.Emitter, head []byte, ins []reassemble.InputSpec, segs ...splice.Segment) (*reassemble.Proposal, error) {
		h, err := emit.Data(head)
		if err != nil {
			return nil, err
		}
		return &reassemble.Proposal{Op: splice.ID, Params: splice.Params{Segments: segs}, Inputs: append([]reassemble.InputSpec{h}, ins...)}, nil
	}
	children := func(emit reassemble.Emitter, rs ...io.Reader) ([]reassemble.InputSpec, error) {
		var out []reassemble.InputSpec
		for _, r := range rs {
			in, err := emit.Child(r, reassemble.Hint{})
			if err != nil {
				return nil, err
			}
			out = append(out, in)
		}
		return out, nil
	}
	// layout: head literal, a, zeros, b; ins are [a, b].
	layout := func(emit reassemble.Emitter, head []byte, ins []reassemble.InputSpec) (*reassemble.Proposal, error) {
		return spliceOf(emit, head, ins, splice.Segment{0, 0, aOff}, splice.Segment{1, 0, 100}, splice.Segment{splice.Zeros, 0, 32}, splice.Segment{2, 0, 68})
	}

	key, iv := bytes.Repeat([]byte{7}, 16), bytes.Repeat([]byte{9}, 16)
	params := aescbc.Params{Key: hex.EncodeToString(key), IV: hex.EncodeToString(iv), Mode: "cbc", Padding: "none"}
	// The object as an encrypted container: "OBJ head" its head, b's last 4 bytes its tail.
	ctr := aesctr.Params{Key: hex.EncodeToString(key), IV: hex.EncodeToString(iv), Head: aOff, Tail: 4}
	framed := func(frame func(o reassemble.Object, emit reassemble.Emitter) (reassemble.InputSpec, error)) func(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) {
		return func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			plain, err := aesctr.Decrypt(ctr, o, o.Size())
			if err != nil {
				return nil, err
			}
			ins, err := children(emit, io.NewSectionReader(plain, 0, plain.Size()))
			if err != nil {
				return nil, err
			}
			f, err := frame(o, emit)
			if err != nil {
				return nil, err
			}
			return &reassemble.Proposal{Op: aesctr.ID, Params: ctr, Inputs: append(ins, f)}, nil
		}
	}
	frameOf := func(o reassemble.Object) []byte {
		f := make([]byte, aOff+4)
		o.ReadAt(f[:aOff], 0)
		o.ReadAt(f[aOff:], o.Size()-4)
		return f
	}
	tests := []struct {
		name    string
		propose func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error)
		ok      bool
	}{
		{"members where they were read", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, sec(o, aOff, 100), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return layout(emit, []byte("OBJ head"), ins)
		}, true},
		{"members swapped", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, sec(o, bOff, 68), sec(o, aOff, 100))
			if err != nil {
				return nil, err
			}
			return spliceOf(emit, []byte("OBJ head"), ins, splice.Segment{0, 0, aOff}, splice.Segment{2, 0, 100}, splice.Segment{splice.Zeros, 0, 32}, splice.Segment{1, 0, 68})
		}, true},
		{"a member out of place", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, sec(o, aOff, 100), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return spliceOf(emit, []byte("OBJ head"), ins, splice.Segment{0, 0, aOff}, splice.Segment{2, 0, 68}, splice.Segment{splice.Zeros, 0, 32}, splice.Segment{1, 0, 100})
		}, false},
		{"wrong header bytes", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, sec(o, aOff, 100), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return layout(emit, []byte("OBJ HEAD"), ins)
		}, false},
		{"zeros over bytes", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, sec(o, aOff, 100), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return spliceOf(emit, []byte("OBJ head"), ins, splice.Segment{0, 0, aOff}, splice.Segment{splice.Zeros, 0, 100}, splice.Segment{splice.Zeros, 0, 32}, splice.Segment{2, 0, 68})
		}, false},
		{"a member copied, compared", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, bytes.NewReader(a), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return layout(emit, []byte("OBJ head"), ins)
		}, true},
		{"a member copied wrong", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			ins, err := children(emit, bytes.NewReader(slices.Concat(a[:99], []byte("x"))), sec(o, bOff, 68))
			if err != nil {
				return nil, err
			}
			return layout(emit, []byte("OBJ head"), ins)
		}, false},
		{"pieces with a hole over zeros", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			p := reassemble.NewPieces(o, []reassemble.Piece{{Off: aOff, Len: 100}, {Off: -1, Len: 32}, {Off: bOff, Len: 68}})
			ins, err := children(emit, io.NewSectionReader(p, 0, p.Size()))
			if err != nil {
				return nil, err
			}
			return spliceOf(emit, []byte("OBJ head"), ins, splice.Segment{0, 0, aOff}, splice.Segment{1, 0, 200})
		}, true},
		{"pieces with a hole over bytes", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			p := reassemble.NewPieces(o, []reassemble.Piece{{Off: -1, Len: 100}, {Off: zOff, Len: 100}})
			ins, err := children(emit, io.NewSectionReader(p, 0, p.Size()))
			if err != nil {
				return nil, err
			}
			return spliceOf(emit, []byte("OBJ head"), ins, splice.Segment{0, 0, aOff}, splice.Segment{1, 0, 200})
		}, false},
		{"decrypted by the op", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			plain, err := aescbc.Decrypt(params, o, o.Size())
			if err != nil {
				return nil, err
			}
			ins, err := children(emit, io.NewSectionReader(plain, 0, plain.Size()))
			if err != nil {
				return nil, err
			}
			return &reassemble.Proposal{Op: aescbc.ID, Params: params, Inputs: ins}, nil
		}, true},
		{"decrypted elsewhere", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			plain, err := aescbc.Decrypt(params, o, o.Size())
			if err != nil {
				return nil, err
			}
			buf := make([]byte, plain.Size())
			plain.ReadAt(buf, 0)
			ins, err := children(emit, bytes.NewReader(buf))
			if err != nil {
				return nil, err
			}
			return &reassemble.Proposal{Op: aescbc.ID, Params: params, Inputs: ins}, nil
		}, false},
		{"decrypted under other params", func(o reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
			plain, err := aescbc.Decrypt(params, o, o.Size())
			if err != nil {
				return nil, err
			}
			ins, err := children(emit, io.NewSectionReader(plain, 0, plain.Size()))
			if err != nil {
				return nil, err
			}
			other := params
			other.IV = hex.EncodeToString(key)
			return &reassemble.Proposal{Op: aescbc.ID, Params: other, Inputs: ins}, nil
		}, false},
		{"decrypted by the op, framed as read", framed(func(o reassemble.Object, emit reassemble.Emitter) (reassemble.InputSpec, error) {
			return emit.Data(frameOf(o))
		}), true},
		{"framed with other bytes", framed(func(o reassemble.Object, emit reassemble.Emitter) (reassemble.InputSpec, error) {
			f := frameOf(o)
			f[len(f)-1] ^= 1
			return emit.Data(f)
		}), false},
		// Compared only inline: a child frame is built, which these ops cannot.
		{"framed by a child", framed(func(o reassemble.Object, emit reassemble.Emitter) (reassemble.InputSpec, error) {
			return emit.Child(bytes.NewReader(frameOf(o)), reassemble.Hint{})
		}), false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			reg := reassemble.NewRegistry()
			reg.RegisterOp(unbuiltLayout{unbuilt{splice.Op{}}})
			reg.RegisterOp(unbuiltInverse{unbuilt{aescbc.Op{}}})
			reg.RegisterOp(unbuiltFramed{unbuiltInverse{unbuilt{aesctr.Op{}}}})
			if err := reg.RegisterAnalyzer(proposeAna{tt.propose}, 0); err != nil {
				t.Fatal(err)
			}
			st := memstore.New()
			arc := newArchive(t, st, reg, reassemble.WithLog(t.Logf))
			d, err := arc.Ingest(context.Background(), bytes.NewReader(obj), reassemble.Hint{})
			if err != nil {
				t.Fatal(err)
			}
			rs, err := st.Recipes(d.ID)
			if err != nil {
				t.Fatal(err)
			}
			if got := len(rs) > 0; got != tt.ok {
				t.Errorf("recipe stored: %v, want %v", got, tt.ok)
			}
		})
	}
}

// TestPiecesReadAt reads at every offset, in several lengths.
func TestPiecesReadAt(t *testing.T) {
	image := make([]byte, 1024)
	rnd := rand.New(rand.NewPCG(1, 2))
	for i := range image {
		image[i] = byte(rnd.Uint32())
	}
	for _, tt := range []struct {
		name   string
		pieces []reassemble.Piece
		size   int64
	}{
		{"one", []reassemble.Piece{{Off: 48, Len: 64}}, 64},
		{"partial last block", []reassemble.Piece{{Off: 48, Len: 53}}, 53},
		{"out of order", []reassemble.Piece{{Off: 640, Len: 32}, {Off: 112, Len: 48}}, 80},
		{"leading hole", []reassemble.Piece{{Off: -1, Len: 80}, {Off: 160, Len: 32}}, 112},
		{"middle hole", []reassemble.Piece{{Off: 16, Len: 16}, {Off: -1, Len: 80}, {Off: 320, Len: 29}}, 125},
		{"trailing hole", []reassemble.Piece{{Off: 480, Len: 32}, {Off: -1, Len: 113}}, 145},
		{"all hole", []reassemble.Piece{{Off: -1, Len: 48}}, 48},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var want []byte
			for _, p := range tt.pieces {
				if p.Off < 0 {
					want = append(want, make([]byte, p.Len)...)
				} else {
					want = append(want, image[p.Off:p.Off+p.Len]...)
				}
			}
			f := reassemble.NewPieces(bytes.NewReader(image), tt.pieces)
			if f.Size() != tt.size {
				t.Fatalf("size %d, want %d", f.Size(), tt.size)
			}
			for off := int64(0); off <= tt.size+1; off++ {
				for _, n := range []int{1, 7, 16, 35, int(tt.size) + 4} {
					p := make([]byte, n)
					k, err := f.ReadAt(p, off)
					end := min(off+int64(n), tt.size)
					if k != int(max(end-off, 0)) || !bytes.Equal(p[:k], want[min(off, tt.size):end]) {
						t.Fatalf("ReadAt(%d bytes, %d) = %d, %v", n, off, k, err)
					}
					if (err == io.EOF) != (k < n) || err != nil && err != io.EOF {
						t.Fatalf("ReadAt(%d bytes, %d): %d bytes, err %v", n, off, k, err)
					}
				}
			}
		})
	}
}
