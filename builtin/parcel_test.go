package builtin

import (
	"bytes"
	"context"
	"errors"
	"io"
	"testing"

	"github.com/klauspost/compress/zstd"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/store/fsstore"
	"github.com/W-Floyd/go-reassemble/store/memstore"
)

// A receiver with nothing but the parcel builds the object from it, and an object behind a key
// gives none.
func TestParcel(t *testing.T) {
	ctx := context.Background()
	text := bundleText(1, 400<<10)
	big := bundleText(2, 3<<20) // several frames
	old := bundleTar(big, text)
	stores := map[string]func(t *testing.T) reassemble.Store{
		"memstore": func(*testing.T) reassemble.Store { return memstore.New() },
		"fsstore": func(t *testing.T) reassemble.Store {
			st, err := fsstore.Init(t.TempDir())
			if err != nil {
				t.Fatal(err)
			}
			return st
		},
	}
	for kind, open := range stores {
		t.Run(kind, func(t *testing.T) {
			a := reassemble.New(open(t), bundleRegistry())
			defer a.Close()
			files := []struct {
				name   string
				b      []byte
				locked bool
			}{
				{"tar", old, false},
				{"delta", bundleTar(bundleEdit(big, 1<<20, "changed"), text), false},
				{"gzip", bundleGzip(old), false},
				{"zip", bundleZip(text, []byte("small"), nil), false},
				{"plain", text, false},
				{"one byte", []byte("x"), false},
				{"locked", bundleLocked(text, bundlePassword), true},
				{"locked, in a tar", bundleTar(bundleLocked(text, bundlePassword)), true},
			}
			for _, f := range files {
				d, err := a.Ingest(ctx, bytes.NewReader(f.b), reassemble.Hint{Path: "f"})
				if err != nil {
					t.Fatal(err)
				}
				if err := a.Store().SetRef(f.name, d.ID); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := a.Pack(ctx); err != nil {
				t.Fatal(err)
			}
			if _, err := a.ParcelBlobs(ctx, []reassemble.Hash{{1}}); !errors.Is(err, reassemble.ErrNotFound) {
				t.Fatalf("a blob it lacks: err %v, want ErrNotFound", err)
			}
			for _, f := range files {
				t.Run(f.name, func(t *testing.T) {
					h := reassemble.HashBLAKE3.Sum(f.b)
					p, err := a.Parcel(ctx, h)
					if f.locked {
						if !errors.Is(err, reassemble.ErrLocked) {
							t.Fatalf("err %v, want ErrLocked", err)
						}
						if _, err := a.ParcelPlan(ctx, h); !errors.Is(err, reassemble.ErrLocked) {
							t.Fatalf("plan: err %v, want ErrLocked", err)
						}
						return
					}
					if err != nil {
						t.Fatal(err)
					}
					defer p.Close()
					var out bytes.Buffer
					if n, err := p.WriteTo(&out); err != nil || n != p.Size || int64(out.Len()) != p.Size {
						t.Fatalf("wrote %d (%d) of %d: %v", n, out.Len(), p.Size, err)
					}
					whole := out.Bytes()
					if got := receive(t, h, whole, whole); !bytes.Equal(got, f.b) {
						t.Fatalf("built %d other bytes, want %d", len(got), len(f.b))
					}

					// The plan, then its blobs in two requests, build it too.
					plan := written(t)(a.ParcelPlan(ctx, h))
					hd, off, err := reassemble.ReadParcelHead(bytes.NewReader(plan))
					if err != nil || off != int64(len(plan)) || !hd.Plan {
						t.Fatalf("plan: %d of %d bytes are its head, %v", off, len(plan), err)
					}
					var ids []reassemble.Hash
					for _, b := range hd.Blobs {
						ids = append(ids, b.ID)
					}
					half := len(ids) / 2
					first, rest := written(t)(a.ParcelBlobs(ctx, ids[:half])), written(t)(a.ParcelBlobs(ctx, ids[half:]))
					if got := receive(t, h, plan, first, rest); !bytes.Equal(got, f.b) {
						t.Fatalf("from its plan, built %d other bytes, want %d", len(got), len(f.b))
					}
				})
			}
		})
	}
}

func written(t *testing.T) func(*reassemble.Parcel, error) []byte {
	return func(p *reassemble.Parcel, err error) []byte {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
		defer p.Close()
		var out bytes.Buffer
		if n, err := p.WriteTo(&out); err != nil || n != p.Size {
			t.Fatalf("wrote %d of %d: %v", n, p.Size, err)
		}
		return out.Bytes()
	}
}

// receive builds h by plan's recipes from the blobs in parcels.
func receive(t *testing.T, h reassemble.Hash, plan []byte, parcels ...[]byte) []byte {
	t.Helper()
	st := memstore.New()
	for _, parcel := range parcels {
		hd, off, err := reassemble.ReadParcelHead(bytes.NewReader(parcel))
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range hd.Blobs {
			raw := parcel[off : off+b.Stored]
			off += b.Stored
			if b.Zstd {
				z, err := zstd.NewReader(bytes.NewReader(raw))
				if err != nil {
					t.Fatal(err)
				}
				raw, err = io.ReadAll(z)
				z.Close()
				if err != nil {
					t.Fatal(err)
				}
			}
			if d := st.PutBlob(raw); d.ID != b.ID || d.Size != b.Size {
				t.Fatalf("blob %s is %s, %d bytes of %d", b.ID, d.ID, d.Size, b.Size)
			}
		}
		if off != int64(len(parcel)) {
			t.Fatalf("parcel of %d bytes ends at %d", len(parcel), off)
		}
	}
	hd, _, err := reassemble.ReadParcelHead(bytes.NewReader(plan))
	if err != nil {
		t.Fatal(err)
	}
	for _, enc := range hd.Recipes {
		r, err := reassemble.DecodeRecipe(enc)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := st.PutRecipe(r); err != nil {
			t.Fatal(err)
		}
	}
	a := reassemble.New(st, Registry())
	defer a.Close()
	var out bytes.Buffer
	if err := a.Build(context.Background(), h, &out); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}
