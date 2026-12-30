//go:build linux || darwin

package mount

import (
	"net/http"
	"strconv"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// webPacked is a blob of a pack under way, and what became of it.
type webPacked struct {
	webFound
	Size    int64     `json:"size"`
	Outcome string    `json:"outcome"` // PackOutcome's
	Kept    int64     `json:"kept"`    // a delta's bytes
	Base    *webFound `json:"base,omitempty"`
}

// webFound is an object and a place it is found at, "" where it has none.
type webFound struct {
	ID   string `json:"id"`
	Name string `json:"name"` // its path in what holds it
	File string `json:"file"` // the file that is in, or it is
}

func (d *drops) found(h reassemble.Hash) (webFound, error) {
	name, ref, err := d.a.FoundAt(h)
	if d.o.Prefix != "" {
		ref = strings.TrimPrefix(ref, d.o.Prefix+"/")
	}
	return webFound{ID: h.String(), Name: name, File: ref}, err
}

// packedAt is the blob at byte at of pack task's.
func (d *drops) packedAt(r *http.Request) (*webPacked, error) {
	task, err := strconv.ParseUint(r.FormValue("task"), 10, 64)
	if err != nil {
		return nil, reassemble.ErrNotFound
	}
	at, err := strconv.ParseInt(r.FormValue("at"), 10, 64)
	if err != nil {
		return nil, reassemble.ErrNotFound
	}
	b, ok := d.a.PackedAt(task, at)
	if !ok {
		return nil, reassemble.ErrNotFound
	}
	w := &webPacked{Size: b.Size, Outcome: b.Outcome.String(), Kept: b.Kept}
	if w.webFound, err = d.found(b.ID); err != nil {
		return nil, err
	}
	if b.Outcome == reassemble.PackDelta {
		base, err := d.found(b.Base)
		if err != nil {
			return nil, err
		}
		w.Base = &base
	}
	return w, nil
}
