package reassemble

import (
	"slices"
	"strings"
)

// KnownAliases is what a store has of some kinds of an object's aliases. A kind neither in
// Aliases nor Pending the object is not to have: the store does not take it (SetAliasKinds,
// SetOptionalAliasKinds) or has it as its identity, or the object is synthetic, no file.
type KnownAliases struct {
	Aliases []Alias
	Pending []DigestKind // an alias pass has yet to compute them
}

// PendingAliases is, for a store of identity hash id that takes the alias kinds taken, those
// of kinds an object with the aliases have, not synthetic, has yet to get.
func PendingAliases(id HashAlgo, taken, kinds []DigestKind, have []Alias) (out []DigestKind) {
	for _, k := range kinds {
		if slices.Contains(taken, k) && k != DigestKind(id) && !slices.ContainsFunc(have, func(a Alias) bool { return a.Kind == k }) {
			out = append(out, k)
		}
	}
	return out
}

// Layer is a way a container's member may be wrapped, as its Kind says.
type Layer int

const (
	NoLayer Layer = iota
	Compressed
	Encrypted
)

// MemberFile is the file a container's member is, out of its layers.
type MemberFile struct {
	Member Hash // zero if no object holds it, and for a directory
	Size   int64
	Data   []byte // the file, not to be changed, if it is empty or an older build's recipe keeps it; else nil
	// Stopped is the layer no recipe opens, NoLayer if the file was reached: Member, Size
	// and Data are then of what is still in that layer.
	Stopped Layer
}

var (
	deflatedBy = []string{"preflate", "rankflate", "zlib"}
	decodedBy  = append([]string{"zipcrypto"}, deflatedBy...) // ops whose first input is a file
)

// layerOf is the outer layer of data of a kind, the ops that rebuild it from their first
// input, and that input's kind. The kinds are analyze/zip's, and analyze/adpcm5's.
func layerOf(kind string) (l Layer, ops []string, in string) {
	if rest, ok := strings.CutPrefix(kind, "zipcrypto-"); ok {
		switch method, _, _ := strings.Cut(rest, "-"); method {
		case "0":
		case "8":
			in = "deflate"
		default:
			in = "zip-method-" + method
		}
		return Encrypted, []string{"zipcrypto"}, in
	}
	switch {
	case kind == "deflate":
		return Compressed, deflatedBy, ""
	case strings.HasPrefix(kind, "adpcm5/"):
		return Compressed, []string{"adpcm5"}, ""
	case strings.HasPrefix(kind, "zip-method-"):
		return Compressed, nil, ""
	case kind == "zip-encrypted":
		return Encrypted, nil, ""
	}
	return NoLayer, nil, ""
}

// FilesOf is MemberFiles for a store: recipes calls fn with the recipes of each of hs that
// has any. It is called once a layer, however many ms are.
func FilesOf(ms []ListedMember, recipes func(hs []Hash, fn func(Hash, []*Recipe)) error) ([]MemberFile, error) {
	out, kinds := make([]MemberFile, len(ms)), make([]string, len(ms))
	in := map[Hash][]int{} // the members each object is to be opened for
	var hs []Hash
	wrapped := func(i int, kind string) {
		l, ops, _ := layerOf(kind)
		f := &out[i]
		f.Stopped, kinds[i] = l, kind
		if len(ops) == 0 || f.Member == (Hash{}) {
			return
		}
		if in[f.Member] == nil {
			hs = append(hs, f.Member)
		}
		in[f.Member] = append(in[f.Member], i)
	}
	for i, m := range ms {
		if m.Empty {
			out[i].Data = []byte{}
			continue
		}
		out[i] = MemberFile{Member: m.Member, Size: m.Size}
		wrapped(i, m.Kind)
	}
	for len(hs) > 0 {
		now, of := hs, in
		hs, in = nil, map[Hash][]int{}
		if err := recipes(now, func(h Hash, rs []*Recipe) {
			for _, i := range of[h] {
				_, ops, inner := layerOf(kinds[i])
				r := rebuiltBy(rs, ops)
				if r == nil {
					continue
				}
				out[i] = MemberFile{Size: r.Inputs[0].Size(), Data: r.Inputs[0].Data}
				if ref := r.Inputs[0].Ref; ref != nil {
					out[i].Member = ref.ID
				}
				wrapped(i, inner)
			}
		}); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// EncodedAs is an object that is another in one layer, Compressed or Encrypted.
type EncodedAs struct {
	ID    Hash
	Layer Layer
}

// Decodes is EncodingsOf for a store: it calls fn with each object that recipes rs's target
// decodes to, and the layer that takes off.
func Decodes(rs []*Recipe, fn func(to Hash, l Layer)) {
	for _, kind := range []string{"deflate", "adpcm5/", "zipcrypto-0"} {
		l, ops, _ := layerOf(kind)
		if r := rebuiltBy(rs, ops); r != nil && r.Inputs[0].Ref != nil {
			fn(r.Inputs[0].Ref.ID, l)
		}
	}
}

// rebuiltBy is the recipe of rs by one of ops, the first but for one a later version of its
// analyzer made: a rescan adds that beside the old.
func rebuiltBy(rs []*Recipe, ops []string) (best *Recipe) {
	for _, r := range rs {
		id, err := r.OpID()
		if err == nil && slices.Contains(ops, id.Name) && len(r.Inputs) > 0 && (best == nil || supersedes(r, best)) {
			best = r
		}
	}
	return best
}
