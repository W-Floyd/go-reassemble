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
	var v struct {
		ID   *Hash   `json:"id"`
		Size *int64  `json:"size"`
		Data *string `json:"data"`
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&v); err != nil {
		return fmt.Errorf("reassemble: input: %w", err)
	}
	switch {
	case v.ID != nil && v.Size != nil && v.Data == nil:
		if *v.Size < 0 {
			return errors.New("reassemble: input: negative size")
		}
		*s = RefTo(*v.ID, *v.Size)
	case v.ID == nil && v.Size == nil && v.Data != nil:
		d, err := base64.StdEncoding.Strict().DecodeString(*v.Data)
		if err != nil {
			return fmt.Errorf("reassemble: input data: %w", err)
		}
		if len(d) > MaxInline {
			return fmt.Errorf("reassemble: input data is %d bytes, over %d", len(d), MaxInline)
		}
		*s = InputSpec{Data: d}
	default:
		return errors.New("reassemble: input must be {id, size} or {data}")
	}
	return nil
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
}

// OpID parses the recipe's op.
func (r *Recipe) OpID() (OpID, error) { return ParseOpID(r.Op) }

// Validate checks the envelope; an op's own Check validates params and inputs.
func (r *Recipe) Validate() error {
	if r.Schema != SchemaVersion {
		return fmt.Errorf("reassemble: recipe schema %d is not supported (want %d)", r.Schema, SchemaVersion)
	}
	if _, err := r.OpID(); err != nil {
		return err
	}
	if r.Target.Size < 0 {
		return errors.New("reassemble: recipe target has a negative size")
	}
	if len(bytes.TrimSpace(r.Params)) == 0 || bytes.TrimSpace(r.Params)[0] != '{' {
		return errors.New("reassemble: recipe params must be an object")
	}
	if r.Inputs == nil {
		return errors.New("reassemble: recipe inputs must be a list")
	}
	if r.Meta != nil {
		for _, e := range r.Meta.Entries {
			if e.Input < 0 || e.Input >= len(r.Inputs) {
				return fmt.Errorf("reassemble: recipe entry %q names input %d of %d", e.Path, e.Input, len(r.Inputs))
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
	c := *r
	c.Meta = nil
	b, err := c.Encode()
	if err != nil {
		return Hash{}, err
	}
	return sha256.Sum256(b), nil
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
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var r Recipe
	if err := dec.Decode(&r); err != nil {
		return nil, fmt.Errorf("reassemble: recipe: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}
