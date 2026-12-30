package reassemble

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// SchemaVersion is the recipe envelope version this package writes. Readers support every
// version ever written.
const SchemaVersion = 1

// MaxInline is the most bytes an input may carry inline; larger data must be an object.
const MaxInline = 4096

// OpID names one frozen version of an op, or a version of an analyzer: "splice@1".
type OpID struct {
	Name    string
	Version int
}

func (id OpID) String() string { return id.Name + "@" + strconv.Itoa(id.Version) }

// ParseOpID reads "name@N", N a positive integer with no sign or leading zeros.
func ParseOpID(s string) (OpID, error) {
	i := strings.LastIndexByte(s, '@')
	if i <= 0 {
		return OpID{}, fmt.Errorf("reassemble: op %q: want name@version", s)
	}
	v := s[i+1:]
	n, err := strconv.Atoi(v)
	if err != nil || n <= 0 || strconv.Itoa(n) != v {
		return OpID{}, fmt.Errorf("reassemble: op %q: version must be a positive integer", s)
	}
	return OpID{s[:i], n}, nil
}

// Target is what a recipe builds: the bytes' identity hash and length. Aliases are not part
// of it: the alias step computes them after the recipe is stored.
type Target struct {
	ID   Hash  `json:"id"`
	Size int64 `json:"size"`
}

func TargetOf(d Digests) Target { return Target(d) }

func (t Target) Digests() Digests { return Digests(t) }

// Ref names another object as a recipe input.
type Ref struct {
	ID   Hash
	Size int64
}

// InputSpec is one recipe input: a reference to an object, or inline bytes. Exactly one of
// Ref and Data is set; Data may be empty but not nil.
type InputSpec struct {
	Ref  *Ref
	Data []byte
}

func RefTo(h Hash, size int64) InputSpec { return InputSpec{Ref: &Ref{h, size}} }

func (s InputSpec) MarshalJSON() ([]byte, error) {
	if s.Ref != nil {
		return json.Marshal(struct {
			ID   Hash  `json:"id"`
			Size int64 `json:"size"`
		}{s.Ref.ID, s.Ref.Size})
	}
	if s.Data == nil {
		return nil, errors.New("reassemble: input has neither a reference nor data")
	}
	return json.Marshal(struct {
		Data string `json:"data"`
	}{base64.StdEncoding.EncodeToString(s.Data)})
}

func (s *InputSpec) UnmarshalJSON(b []byte) error {
	var v inputJSON
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("reassemble: input: %w", err)
	}
	var err error
	*s, err = v.spec()
	return err
}

// inputJSON is an InputSpec's encoding.
type inputJSON struct {
	ID   *Hash   `json:"id"`
	Size *int64  `json:"size"`
	Data *string `json:"data"`
}

func (v *inputJSON) spec() (InputSpec, error) {
	ref, err := inputRef(v.ID, v.Size, v.Data != nil)
	if err != nil || ref != nil {
		return InputSpec{Ref: ref}, err
	}
	d, err := base64.StdEncoding.Strict().DecodeString(*v.Data)
	if err != nil {
		return InputSpec{}, fmt.Errorf("reassemble: input data: %w", err)
	}
	if len(d) > MaxInline {
		return InputSpec{}, fmt.Errorf("reassemble: input data is %d bytes, over %d", len(d), MaxInline)
	}
	return InputSpec{Data: d}, nil
}

// inputRef is the object an input names, nil for one of inline data.
func inputRef(id *Hash, size *int64, data bool) (*Ref, error) {
	switch {
	case id != nil && size != nil && !data:
		if *size < 0 {
			return nil, errors.New("reassemble: input: negative size")
		}
		return &Ref{*id, *size}, nil
	case id == nil && size == nil && data:
		return nil, nil
	}
	return nil, errors.New("reassemble: input must be {id, size} or {data}")
}

// Size is the input's length, inline or referenced.
func (s InputSpec) Size() int64 {
	if s.Ref != nil {
		return s.Ref.Size
	}
	return int64(len(s.Data))
}

// Entry names a recipe input as its container named it. Not used to build. Hard links to one
// file are entries of one input.
type Entry struct {
	Input int    `json:"input"`
	Path  string `json:"path"`
	Mode  string `json:"mode,omitempty"`
	Kind  string `json:"kind,omitempty"` // the Hint.Kind it was emitted with, for rescan
	// Empty says the input, compressed, is of an empty file, as read, not declared. Set for
	// deflate only: an encrypted member's Kind may carry its size.
	Empty bool `json:"empty,omitempty"`
}

// EmptyFile is a file of no bytes a container holds: no input is it.
type EmptyFile struct {
	Path string `json:"path"`
	Mode string `json:"mode,omitempty"`
}

// Meta is provenance and browsing aids. It is not part of a recipe's ID.
type Meta struct {
	Analyzer string  `json:"analyzer,omitempty"`
	Tool     string  `json:"tool,omitempty"`
	Created  string  `json:"created,omitempty"`
	Entries  []Entry `json:"entries,omitempty"`
	// Empty are the container's empty files, in its order, but for those stored compressed,
	// which are Entries.
	Empty []EmptyFile `json:"empty,omitempty"`
}

// Recipe builds Target by applying one op to its inputs.
type Recipe struct {
	Schema int             `json:"reassemble"`
	Target Target          `json:"target"`
	Op     string          `json:"op"`
	Params json.RawMessage `json:"params"`
	Inputs []InputSpec     `json:"inputs"`
	Meta   *Meta           `json:"meta,omitempty"`

	known *knownID // of one read from a store
}

// knownID is a recipe's ID, and what it had when it was given: with other fields, or a copy's
// replaced, it is not its ID.
type knownID struct {
	id     Hash
	schema int
	target Target
	op     string
	params []byte
	inputs []InputSpec
}

func sameSlice[T any](a, b []T) bool {
	return len(a) == len(b) && (len(a) == 0 || &a[0] == &b[0])
}

// SetID has ID give id, which a store kept r under, rather than encode r. Call it before r is shared.
// The elements of Params and Inputs are not to change after it.
func (r *Recipe) SetID(id Hash) {
	r.known = &knownID{id, r.Schema, r.Target, r.Op, r.Params, r.Inputs}
}

// OpID parses the recipe's op.
func (r *Recipe) OpID() (OpID, error) { return ParseOpID(r.Op) }

// Validate checks the envelope; an op's own Check validates params and inputs.
func (r *Recipe) Validate() error {
	if err := validEnvelope(r.Schema, r.Target, r.Op, r.Meta, len(r.Inputs), r.Inputs != nil); err != nil {
		return err
	}
	if len(bytes.TrimSpace(r.Params)) == 0 || bytes.TrimSpace(r.Params)[0] != '{' {
		return errors.New("reassemble: recipe params must be an object")
	}
	return nil
}

func validEnvelope(schema int, target Target, op string, meta *Meta, inputs int, listed bool) error {
	if schema != SchemaVersion {
		return fmt.Errorf("reassemble: recipe schema %d is not supported (want %d)", schema, SchemaVersion)
	}
	if _, err := ParseOpID(op); err != nil {
		return err
	}
	if target.Size < 0 {
		return errors.New("reassemble: recipe target has a negative size")
	}
	if !listed {
		return errors.New("reassemble: recipe inputs must be a list")
	}
	if meta != nil {
		for _, e := range meta.Entries {
			if e.Input < 0 || e.Input >= inputs {
				return fmt.Errorf("reassemble: recipe entry %q names input %d of %d", e.Path, e.Input, inputs)
			}
		}
	}
	return nil
}

// Encode returns the recipe in canonical form, meta included.
func (r *Recipe) Encode() ([]byte, error) {
	if err := r.Validate(); err != nil {
		return nil, err
	}
	b, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	return Canonical(b)
}

// ID is the SHA-256 of the canonical encoding without meta, so the same recipe found twice
// is stored once. It names a recipe, not an object, so it is SHA-256 whatever the store's
// identity hash: the same recipe has the same ID in every store.
func (r *Recipe) ID() (Hash, error) {
	if k := r.known; k != nil && k.schema == r.Schema && k.target == r.Target && k.op == r.Op && sameSlice(k.params, r.Params) && sameSlice(k.inputs, r.Inputs) {
		return k.id, nil
	}
	c := *r
	c.Meta = nil
	b, err := c.Encode()
	if err != nil {
		return Hash{}, err
	}
	return sha256.Sum256(b), nil
}

// EncodeID is Encode and ID, for little more than either.
func (r *Recipe) EncodeID() ([]byte, Hash, error) {
	b, err := r.Encode()
	if err != nil {
		return nil, Hash{}, err
	}
	if r.Meta == nil {
		return b, sha256.Sum256(b), nil
	}
	m, err := json.Marshal(r.Meta)
	if err == nil {
		m, err = Canonical(m)
	}
	if err != nil {
		return nil, Hash{}, err
	}
	// Keys are sorted, so only inputs are before it: hex, numbers and base64, none of which hold it.
	m = append([]byte(`,"meta":`), m...)
	i := bytes.Index(b, m[:len(`,"meta":`)])
	if i < 0 || !bytes.HasPrefix(b[i:], m) {
		id, err := r.ID()
		return b, id, err
	}
	h := sha256.New()
	h.Write(b[:i])
	h.Write(b[i+len(m):])
	return b, Hash(h.Sum(nil)), nil
}

// DecodeRecipe parses and validates a recipe, rejecting unknown fields.
func DecodeRecipe(b []byte) (*Recipe, error) {
	r, err := DecodeStoredRecipe(b)
	if err != nil {
		return nil, err
	}
	p, err := Canonical(r.Params)
	if err != nil {
		return nil, err
	}
	r.Params = p
	return r, nil
}

// DecodeStoredRecipe is DecodeRecipe for a store's own encoding (Encode's), whose params
// are canonical already.
func DecodeStoredRecipe(b []byte) (*Recipe, error) {
	// Recipe's own fields, but for its inputs: InputSpec.UnmarshalJSON would parse each again.
	var j struct {
		Schema int             `json:"reassemble"`
		Target Target          `json:"target"`
		Op     string          `json:"op"`
		Params json.RawMessage `json:"params"`
		Inputs []inputJSON     `json:"inputs"`
		Meta   *Meta           `json:"meta"`
	}
	if err := decodeStrict(b, &j); err != nil {
		return nil, err
	}
	r := &Recipe{Schema: j.Schema, Target: j.Target, Op: j.Op, Params: j.Params, Meta: j.Meta}
	if j.Inputs != nil {
		r.Inputs = make([]InputSpec, len(j.Inputs))
	}
	for i := range j.Inputs {
		var err error
		if r.Inputs[i], err = j.Inputs[i].spec(); err != nil {
			return nil, fmt.Errorf("reassemble: recipe: %w", err)
		}
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func decodeStrict(b []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("reassemble: recipe: %w", err)
	}
	return nil
}

// RecipeSummary is what a walk over every recipe reads of each: all but its params and
// inline data.
type RecipeSummary struct {
	ID     Hash // Recipe.ID
	Target Target
	Op     string
	Meta   *Meta
	Refs   []*Ref // each input's, nil where it is inline
}

// Summary is r's RecipeSummary, id being its ID, which costs encoding it.
func (r *Recipe) Summary(id Hash) *RecipeSummary {
	s := &RecipeSummary{ID: id, Target: r.Target, Op: r.Op, Meta: r.Meta, Refs: make([]*Ref, len(r.Inputs))}
	for i, in := range r.Inputs {
		s.Refs[i] = in.Ref
	}
	return s
}

// skipped is a value read past, present or not.
type skipped struct{}

func (*skipped) UnmarshalJSON([]byte) error { return nil }

// DecodeStoredSummary is the summary of recipe id from its encoding. It rejects what
// DecodeStoredRecipe does, params and data aside: GC sweeps what no recipe it read names, so
// one of a later schema must fail it.
func DecodeStoredSummary(id Hash, b []byte) (*RecipeSummary, error) {
	var j struct {
		Schema int      `json:"reassemble"`
		Target Target   `json:"target"`
		Op     string   `json:"op"`
		Params *skipped `json:"params"`
		Inputs []struct {
			ID   *Hash    `json:"id"`
			Size *int64   `json:"size"`
			Data *skipped `json:"data"`
		} `json:"inputs"`
		Meta *Meta `json:"meta"`
	}
	if err := decodeStrict(b, &j); err != nil {
		return nil, err
	}
	if err := validEnvelope(j.Schema, j.Target, j.Op, j.Meta, len(j.Inputs), j.Inputs != nil); err != nil {
		return nil, err
	}
	s := &RecipeSummary{ID: id, Target: j.Target, Op: j.Op, Meta: j.Meta, Refs: make([]*Ref, len(j.Inputs))}
	for i, in := range j.Inputs {
		var err error
		if s.Refs[i], err = inputRef(in.ID, in.Size, in.Data != nil); err != nil {
			return nil, fmt.Errorf("reassemble: recipe: %w", err)
		}
	}
	return s, nil
}
