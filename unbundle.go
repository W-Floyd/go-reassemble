package reassemble

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/klauspost/compress/zstd"
	"golang.org/x/sync/errgroup"
)

// Bundle is a bundle being read (Export).
type Bundle struct {
	Hash    HashAlgo     // its objects' identity hash: a store it is imported to has the same
	Targets []BundleItem // what it builds, their names distinct and fit for files (ValidRefName)
	Have    []BundleItem // what its receiver must have
	Ops     []string     // what builds it
	Bytes   int64        // its blobs', as it says

	recipes, blobs int
	z              *zstd.Decoder
	r              *bufio.Reader
}

// OpenBundle reads r's header. Close it once done; r stays the caller's.
func OpenBundle(r io.Reader) (*Bundle, error) {
	magic := make([]byte, len(bundleMagic))
	if _, err := io.ReadFull(r, magic); err != nil || string(magic) != bundleMagic {
		if s := string(magic); err == nil && strings.HasPrefix(s, bundleMagic[:len(bundleMagic)-2]) {
			return nil, fmt.Errorf("reassemble: bundle format %q is not one this build reads", strings.TrimSpace(s))
		}
		return nil, errors.New("reassemble: not a bundle")
	}
	z, err := zstd.NewReader(r, zstd.WithDecoderMaxWindow(bundleWindow))
	if err != nil {
		return nil, err
	}
	b := &Bundle{z: z, r: bufio.NewReaderSize(z, 1<<20)}
	var hd bundleHeader
	h, err := b.sized()
	if err == nil {
		err = json.Unmarshal(h, &hd)
	}
	if err == nil {
		err = checkBundleNames(hd.Targets)
	}
	if err == nil && len(hd.Targets) == 0 {
		err = errors.New("no targets")
	}
	if err != nil {
		z.Close()
		return nil, bundleError(err)
	}
	b.Hash, b.Targets, b.Have, b.Ops, b.Bytes = hd.Hash, hd.Targets, hd.Have, hd.Ops, hd.Bytes
	b.recipes, b.blobs = hd.Recipes, hd.Blobs
	return b, nil
}

func (b *Bundle) Close() { b.z.Close() }

func bundleError(err error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		return errors.New("reassemble: bundle is cut short")
	}
	return fmt.Errorf("reassemble: bundle: %w", err)
}

// sized reads a length and as many bytes, taking memory only for those that come.
func (b *Bundle) sized() ([]byte, error) {
	n, err := binary.ReadUvarint(b.r)
	if err != nil {
		return nil, err
	}
	if n > 1<<31 {
		return nil, fmt.Errorf("a record of %d bytes", n)
	}
	var buf bytes.Buffer
	if _, err := io.CopyN(&buf, b.r, int64(n)); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ImportReport is what Import added.
type ImportReport struct {
	Recipes, Blobs int
	Bytes          int64 // the blobs'
}

// MissingError are the objects a bundle needs its receiver to have, and it lacks.
type MissingError []BundleItem

func (e MissingError) Error() string {
	var ss []string
	for _, h := range e {
		ss = append(ss, fmt.Sprintf("%s (%s, %d bytes)", h.Name, h.ID, h.Size))
	}
	return "reassemble: bundle needs " + strings.Join(ss, ", ")
}

type bundleRecipe struct {
	r         *Recipe
	synthetic bool
	level     int // over the recipes it reads through
}

// Import adds what b's targets need to the store, but for what it can build already. A
// recipe is stored once it has built its target, so that a bad bundle leaves only bytes no
// ref reaches; with trust it is stored unproven, for a store used only to build the targets,
// whose builds are checked. The caller sets refs to the targets.
func (a *Archive) Import(ctx context.Context, b *Bundle, trust bool) (ImportReport, error) {
	var rep ImportReport
	if b.Hash != a.id {
		return rep, fmt.Errorf("reassemble: bundle names objects by %s, the store by %s", b.Hash, a.id)
	}
	var lack []string
	for _, s := range b.Ops {
		if id, err := ParseOpID(s); err != nil {
			return rep, bundleError(err)
		} else if _, ok := a.reg.Op(id); !ok {
			lack = append(lack, s)
		}
	}
	if len(lack) > 0 {
		return rep, fmt.Errorf("reassemble: this build has no op for the bundle's %s", strings.Join(lack, ", "))
	}
	defer a.writing()()
	err := a.batch(func(a *Archive) error {
		stop := a.checkpoints(nil)
		err := a.importBundle(ctx, b, trust, &rep)
		if cerr := stop(); err == nil {
			err = cerr
		}
		return err
	})
	return rep, err
}

func (a *Archive) importBundle(ctx context.Context, b *Bundle, trust bool, rep *ImportReport) error {
	ctx, t := a.withTask(ctx, "import", b.Targets[0].Name, b.Bytes)
	defer t.End()
	// had is whether the store builds h, pinned if so.
	p := a.planner()
	had := func(h Hash, size int64) (bool, error) {
		n, err := p.plan(h)
		var u *UnbuildableError
		switch {
		case errors.Is(err, ErrNotFound) || errors.As(err, &u):
			return false, nil
		case err != nil:
			return false, err
		case n.size != size:
			return false, bundleError(fmt.Errorf("%s is %d bytes, not %d", h, n.size, size))
		}
		_, err = a.pin(h)
		return true, err
	}
	var missing MissingError
	for _, h := range b.Have {
		if ok, err := had(h.ID, h.Size); err != nil {
			return err
		} else if !ok {
			missing = append(missing, h)
		}
	}
	if len(missing) > 0 {
		return missing
	}

	recipes := map[Hash]*bundleRecipe{}
	for range b.recipes {
		flags, err := b.r.ReadByte()
		if err != nil {
			return bundleError(err)
		}
		enc, err := b.sized()
		if err != nil {
			return bundleError(err)
		}
		r, err := DecodeRecipe(enc)
		if err != nil {
			return bundleError(err)
		}
		if recipes[r.Target.ID] != nil {
			return bundleError(fmt.Errorf("two recipes for %s", r.Target.ID))
		}
		recipes[r.Target.ID] = &bundleRecipe{r: r, synthetic: flags&bundleSynthetic != 0}
	}

	// What is needed: recipes in levels, each after those it reads through, and blobs.
	var levels [][]*bundleRecipe
	blobs := map[Hash]int64{}
	level := map[Hash]int{} // -1 while on the path
	var need func(h Hash, size int64) (int, error)
	need = func(h Hash, size int64) (int, error) {
		if l, ok := level[h]; ok {
			if l < 0 {
				return 0, bundleError(fmt.Errorf("%s is built from itself", h))
			}
			return l, nil
		}
		if ok, err := had(h, size); err != nil || ok {
			level[h] = 0
			return 0, err
		}
		br := recipes[h]
		if br == nil {
			blobs[h], level[h] = size, 0
			return 0, nil
		}
		if br.r.Target.Size != size {
			return 0, bundleError(fmt.Errorf("%s is %d bytes, not %d", h, br.r.Target.Size, size))
		}
		level[h] = -1
		l := 0
		for _, in := range br.r.Inputs {
			if in.Ref == nil {
				continue
			}
			k, err := need(in.Ref.ID, in.Ref.Size)
			if err != nil {
				return 0, err
			}
			l = max(l, k)
		}
		if l == len(levels) {
			levels = append(levels, nil)
		}
		levels[l] = append(levels[l], br)
		level[h] = l + 1
		return l + 1, nil
	}
	for _, tg := range b.Targets {
		if _, err := need(tg.ID, tg.Size); err != nil {
			return err
		}
	}

	for range b.blobs {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := a.importBlob(ctx, b, blobs, rep, t); err != nil {
			return err
		}
	}
	for h := range blobs {
		return bundleError(fmt.Errorf("%s is not in it", h))
	}
	if _, err := b.r.ReadByte(); err != io.EOF { // and the stream's checksum
		if err == nil {
			err = errors.New("data after its end")
		}
		return bundleError(err)
	}

	// One planner for all: what it plans stays good as objects are added, and an object once
	// proven is planned as its proof was.
	p = a.planner()
	for _, brs := range levels {
		if err := a.importRecipes(ctx, p, brs, trust); err != nil {
			return err
		}
		rep.Recipes += len(brs)
	}
	return nil
}

// importBlob reads b's next blob, and stores it if want has it, taking it out.
func (a *Archive) importBlob(ctx context.Context, b *Bundle, want map[Hash]int64, rep *ImportReport, t *Task) error {
	flags, err := b.r.ReadByte()
	if err != nil {
		return bundleError(err)
	}
	var h Hash
	if _, err := io.ReadFull(b.r, h[:]); err != nil {
		return bundleError(err)
	}
	n, err := binary.ReadUvarint(b.r)
	if err != nil || n > 1<<62 {
		return bundleError(errors.Join(err, fmt.Errorf("%s: bad size", h)))
	}
	size := int64(n)
	r := &ctxReader{ctx, &taskReader{io.LimitReader(b.r, size), t}}
	need, ok := want[h]
	if !ok { // had already
		if k, err := io.Copy(io.Discard, r); err != nil {
			return bundleError(err)
		} else if k != size {
			return bundleError(io.ErrUnexpectedEOF)
		}
		return nil
	}
	src, d, err := a.open(r)
	if err != nil {
		return bundleError(err)
	}
	defer src.Discard()
	if d.Size != size {
		return bundleError(io.ErrUnexpectedEOF)
	}
	if d.ID != h || size != need {
		return bundleError(fmt.Errorf("%s is wrong: %s, %d bytes, want %d", h, d.ID, size, need))
	}
	if err := errors.Join(a.adopt(src, d), a.recordHead(src, d)); err != nil {
		return err
	}
	if flags&bundleSynthetic != 0 {
		if err := a.markSynthetic(h); err != nil {
			return err
		}
	}
	delete(want, h)
	rep.Blobs++
	rep.Bytes += size
	return nil
}

// importRecipes stores brs, none of which reads through another, each once built unless trust.
func (a *Archive) importRecipes(ctx context.Context, p *planner, brs []*bundleRecipe, trust bool) error {
	nodes := make([]*node, len(brs))
	heads := make([]*Hash, len(brs)) // nil if not built
	auxes := make([][]byte, len(brs))
	for i, br := range brs {
		n, err := p.planRecipe(br.r)
		if err != nil {
			return bundleError(err)
		}
		nodes[i] = n
	}
	_, t := a.countTask(ctx, "prove", "", "recipes", int64(len(brs)))
	defer t.End()
	g, gctx := errgroup.WithContext(ctx)
	g.SetLimit(max(1, a.jobs))
	for i, n := range nodes {
		// Without its index, each of a thousand members cut from what n decompresses would
		// decompress it from the start; the bundle leaves it to be made here. A layout has none.
		dec, ok := n.op.(Decoder)
		_, layout := n.op.(Layout)
		if ok = ok && !layout && len(n.inputs) == 1; trust && !ok {
			continue
		}
		g.Go(func() error {
			hd := a.newHeadDigester()
			var err error
			if ok {
				auxes[i], err = a.decodeNode(gctx, dec, n, hd)
			} else {
				_, err = a.run(gctx, n, hd)
			}
			if err != nil {
				return bundleError(err)
			}
			h := hd.Sum()
			heads[i] = &h
			t.Add(1)
			return nil
		})
	}
	if err := g.Wait(); err != nil {
		return err
	}
	em := &emitter{a: a, ctx: ctx}
	for i, br := range brs {
		tg := br.r.Target
		if aux := auxes[i]; aux != nil {
			in, err := em.Data(aux)
			if len(aux) > MaxInline {
				in, err = em.Raw(bytes.NewReader(aux))
			}
			if err != nil {
				return err
			}
			br.r.Inputs = append(br.r.Inputs, in)
			if nodes[i], err = p.planRecipe(br.r); err != nil {
				return err
			}
		}
		if _, err := a.putRecipe(br.r); err != nil {
			return err
		}
		if heads[i] != nil {
			if err := a.store.AddHead(*heads[i], tg.Size, tg.ID); err != nil {
				return err
			}
		}
		if br.synthetic {
			if err := a.markSynthetic(tg.ID); err != nil {
				return err
			}
		}
		p.memo[tg.ID] = nodes[i]
	}
	return nil
}

// decodeNode builds n to w by its op's Decode, checked, and returns what that gives.
func (a *Archive) decodeNode(ctx context.Context, dec Decoder, n *node, w io.Writer) (aux []byte, err error) {
	inputs := a.inputsOf(ctx, n)
	dg := a.newDigester(-1)
	aux, err = dec.Decode(ctx, a, n.recipe.Params, inputs, io.MultiWriter(w, dg))
	if err := errors.Join(err, closeInputs(inputs)); err != nil {
		return nil, fmt.Errorf("%s: %w", n.recipe.Op, err)
	}
	return aux, built(n, dg.Sum())
}
