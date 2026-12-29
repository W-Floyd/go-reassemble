package reassemble

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/klauspost/compress/zstd"
)

// A parcel is what builds one object, for a receiver that builds it itself (a browser): the
// recipes, then each blob they need as the store holds it, byte for byte. Making one takes
// lookups and file reads: nothing is built, decompressed or compressed but the head. A bundle
// (Export) is smaller, and costs the sender all of those.
//
//	magic, uint32 LE length of the head, the head (zstd of ParcelHead as JSON), the blobs
//
// A receiver that keeps blobs asks for the head alone (ParcelPlan), then for those it lacks
// (ParcelBlobs), as parcels without recipes.
const parcelMagic = "reassemble parcel 0\n"

// maxParcelHead bounds the head a receiver reads.
const maxParcelHead = 1 << 30

// ErrLocked is an object only recipes holding a key (Keyed) build: a parcel would give it away.
var ErrLocked = errors.New("reassemble: built with a key, which a parcel does not carry")

// ParcelHead is all of a parcel but its blobs.
type ParcelHead struct {
	Hash    HashAlgo          `json:"hash"`
	Target  *Ref              `json:"target,omitempty"` // none in ParcelBlobs'
	Recipes []json.RawMessage `json:"recipes,omitempty"`
	Blobs   []ParcelBlob      `json:"blobs"`          // in the order their bytes follow, but in a plan
	Plan    bool              `json:"plan,omitempty"` // no bytes follow, nor say Blobs how they are stored
}

// ParcelBlob is a blob of Size bytes, taking Stored in the parcel: as they are, or, if Zstd,
// zstd, in its seekable format if Seekable.
type ParcelBlob struct {
	ID     Hash  `json:"id"`
	Size   int64 `json:"size"`
	Stored int64 `json:"stored"`
	Zstd   bool  `json:"zstd,omitempty"`

	Seekable bool `json:"seekable,omitempty"`
}

// Parcel is a parcel ready to be sent. Close it.
type Parcel struct {
	Head  ParcelHead
	Size  int64 // all that WriteTo writes
	Files int   // blobs sent from files of their own
	head  []byte
	from  []parcelSource
	free  func()
}

type parcelSource struct {
	path string // else b
	b    []byte
}

// Parcel is all that builds h: the recipes that send the fewest bytes, near enough, as
// Export, and the blobs.
func (a *Archive) Parcel(ctx context.Context, h Hash) (*Parcel, error) {
	return a.parcel(ctx, h, false)
}

// ParcelPlan is h's parcel without its blobs' bytes.
func (a *Archive) ParcelPlan(ctx context.Context, h Hash) (*Parcel, error) {
	return a.parcel(ctx, h, true)
}

func (a *Archive) parcel(ctx context.Context, h Hash, plan bool) (_ *Parcel, err error) {
	release, err := a.pinRead(h)
	if err != nil {
		return nil, err
	}
	defer func() {
		if err != nil {
			release()
		}
	}()
	e := &exporter{a: a, ctx: ctx, p: a.planner(), memo: map[Hash]*pick{}, path: map[Hash]bool{}}
	e.p.begin()
	root, err := e.choose(h)
	if err != nil {
		return nil, err
	}
	p := &Parcel{Head: ParcelHead{Hash: a.id, Target: &Ref{h, root.size}, Plan: plan, Blobs: []ParcelBlob{}}, free: release}
	for _, n := range inputsFirst([]*pick{root}) {
		switch {
		case n.locked:
			return nil, fmt.Errorf("%w: %s", ErrLocked, n.hash)
		case n.recipe != nil:
			r := *n.recipe
			if r.Meta != nil { // names of what it holds, which no build reads
				r.Meta = &Meta{Analyzer: r.Meta.Analyzer}
			}
			b, err := r.Encode()
			if err != nil {
				return nil, err
			}
			p.Head.Recipes = append(p.Head.Recipes, b)
		case plan:
			p.Head.Blobs = append(p.Head.Blobs, ParcelBlob{ID: n.hash, Size: n.size})
		default:
			if err := p.add(a, n.hash); err != nil {
				return nil, err
			}
		}
	}
	if err := p.seal(); err != nil {
		return nil, err
	}
	return p, nil
}

// ParcelBlobs is a parcel of those blobs alone. One the store no longer holds as bytes (pack
// made a recipe of it since the plan that named it) is ErrNotFound: plan again.
func (a *Archive) ParcelBlobs(ctx context.Context, hs []Hash) (*Parcel, error) {
	p := &Parcel{Head: ParcelHead{Hash: a.id, Blobs: []ParcelBlob{}}, free: func() {}}
	for _, h := range hs {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if err := p.add(a, h); err != nil {
			return nil, err
		}
	}
	if err := p.seal(); err != nil {
		return nil, err
	}
	return p, nil
}

// add puts blob h in p, as it is stored.
func (p *Parcel) add(a *Archive, h Hash) (err error) {
	b, src := ParcelBlob{ID: h}, parcelSource{}
	if s, ok := a.store.(interface {
		BlobAsStored(Hash) (path string, data []byte, zstd bool, size int64, err error)
	}); ok {
		src.path, src.b, b.Zstd, b.Size, err = s.BlobAsStored(h)
	} else {
		src.b, err = a.readBlob(h)
		b.Size = int64(len(src.b))
	}
	if err != nil {
		return err
	}
	b.Stored = int64(len(src.b))
	if src.path != "" {
		fi, err := os.Stat(src.path)
		if errors.Is(err, os.ErrNotExist) { // moved to trash meanwhile
			return fmt.Errorf("%w: blob %s", ErrNotFound, h)
		} else if err != nil {
			return err
		}
		b.Stored, b.Seekable = fi.Size(), b.Zstd
		p.Files++
	}
	p.Head.Blobs, p.from = append(p.Head.Blobs, b), append(p.from, src)
	p.Size += b.Stored
	return nil
}

// seal encodes p's head.
func (p *Parcel) seal() error {
	j, err := json.Marshal(p.Head)
	if err != nil {
		return err
	}
	z, err := zstd.NewWriter(nil)
	if err != nil {
		return err
	}
	defer z.Close()
	enc := z.EncodeAll(j, nil)
	p.head = binary.LittleEndian.AppendUint32([]byte(parcelMagic), uint32(len(enc)))
	p.head = append(p.head, enc...)
	p.Size += int64(len(p.head))
	return nil
}

func (a *Archive) readBlob(h Hash) ([]byte, error) {
	b, err := a.store.OpenBlob(h)
	if err != nil {
		return nil, err
	}
	defer b.Close()
	return io.ReadAll(b)
}

// WriteTo sends p. Blob files are copied by io.Copy, so to a socket the kernel sends them.
func (p *Parcel) WriteTo(w io.Writer) (int64, error) {
	k, err := w.Write(p.head)
	n := int64(k)
	if err != nil {
		return n, err
	}
	for i, src := range p.from {
		var k int64
		if src.path == "" {
			k, err = io.Copy(w, bytes.NewReader(src.b))
		} else {
			k, err = sendFile(w, src.path)
		}
		n += k
		if want := p.Head.Blobs[i].Stored; err == nil && k != want {
			err = fmt.Errorf("reassemble: parcel: %s is %d bytes, not %d", p.Head.Blobs[i].ID, k, want)
		}
		if err != nil {
			return n, err
		}
	}
	return n, nil
}

func sendFile(w io.Writer, path string) (int64, error) {
	f, err := os.Open(path)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	return io.Copy(w, f)
}

// Close lets go of what p pinned.
func (p *Parcel) Close() { p.free() }

// ReadParcelHead reads a parcel's head, and returns where its blobs begin.
func ReadParcelHead(r io.Reader) (*ParcelHead, int64, error) {
	b := make([]byte, len(parcelMagic)+4)
	if _, err := io.ReadFull(r, b); err != nil || string(b[:len(parcelMagic)]) != parcelMagic {
		return nil, 0, errors.New("reassemble: not a parcel")
	}
	n := binary.LittleEndian.Uint32(b[len(parcelMagic):])
	if n > maxParcelHead {
		return nil, 0, fmt.Errorf("reassemble: parcel: a head of %d bytes", n)
	}
	enc := make([]byte, n)
	if _, err := io.ReadFull(r, enc); err != nil {
		return nil, 0, fmt.Errorf("reassemble: parcel: %w", err)
	}
	z, err := zstd.NewReader(nil, zstd.WithDecoderMaxMemory(maxParcelHead))
	if err != nil {
		return nil, 0, err
	}
	defer z.Close()
	j, err := z.DecodeAll(enc, nil)
	if err != nil {
		return nil, 0, fmt.Errorf("reassemble: parcel: %w", err)
	}
	var hd ParcelHead
	if err := json.Unmarshal(j, &hd); err != nil {
		return nil, 0, fmt.Errorf("reassemble: parcel: %w", err)
	}
	return &hd, int64(len(b)) + int64(n), nil
}
