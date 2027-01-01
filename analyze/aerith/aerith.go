// Package aerith decomposes an aerith update container into its metadata header
// and the plain disk image inside it, rebuilt byte-for-byte. Named for the
// device updater that builds and reads it.
//
// A container begins with the magic AA 78 31 18, then a 6144-byte header, then a
// partitioned (MBR) disk image stored in the clear, which the mbr, partition and
// filesystem analyzers take over. The win is dedup: the image's files, shared
// between releases, are stored once.
//
// The header is twelve 512-byte slots, each an independent RC4 stream keyed from
// a password. Without a password the header is opaque and kept whole by the
// aerithwrap@1 op. With the passwords — from a maintainer's secrets directory,
// the ordinary password path — the analyzer decrypts the slots and emits each as
// a child, rebuilt by the aerithhdr@1 op; the eleven-or-so slots a release leaves
// unchanged then dedup between releases, and are browsable. Passwords are never
// hardcoded here.
package aerith

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"io"
	"slices"

	reassemble "github.com/W-Floyd/go-reassemble"
	"github.com/W-Floyd/go-reassemble/ops/aerithhdr"
	"github.com/W-Floyd/go-reassemble/ops/aerithwrap"
)

var ID = reassemble.OpID{Name: "aerith", Version: 1}

// Image is the name the disk image is listed by: a container gives it none.
const Image = "image.bin"

// PasswordNote is the store-note namespace opened slot passwords are remembered
// under and recalled from, so a password found on one container opens the next.
const PasswordNote = "aerith.password"

// magic begins every container.
var magic = []byte{0xAA, 0x78, 0x31, 0x18}

// minImage is the smallest disk image worth claiming: one 512-byte MBR sector.
const minImage = 512

type Analyzer struct {
	// Passwords are tried, in order, to decrypt each header slot.
	Passwords []string
	// Recalled is the passwords opened on earlier containers, as of the run's
	// start: a snapshot for Fingerprint, set by Refresh.
	Recalled []string
}

// New is an Analyzer with the passwords to try against the header slots.
func New(passwords []string) Analyzer { return Analyzer{Passwords: passwords} }

func (Analyzer) ID() reassemble.OpID { return ID }

// Refresh snapshots the passwords opened on earlier containers, so adding one
// busts the cache for containers left opaque before it was known.
func (a Analyzer) Refresh(nr reassemble.NoteReader) reassemble.Analyzer {
	a.Recalled, _ = nr.Note(PasswordNote)
	return a
}

// Fingerprint changes with the passwords: a new one can decrypt a header that
// stayed opaque before, so a change re-tries it on rescan. Empty with no
// passwords, so the default registration never revisits.
func (a Analyzer) Fingerprint() string {
	if len(a.Passwords) == 0 && len(a.Recalled) == 0 {
		return ""
	}
	pws := slices.Concat(a.Passwords, a.Recalled)
	slices.Sort(pws)
	sum := reassemble.DefaultHash.Sum([]byte(fmt.Sprintf("%q", slices.Compact(pws))))
	return sum.String()[:16]
}

func hasMagic(head []byte) bool {
	return len(head) >= len(magic) && string(head[:len(magic)]) == string(magic)
}

// Sniff takes a file that begins with the container magic and is long enough to
// hold the header and a minimal disk image.
func (Analyzer) Sniff(head []byte, size int64, _ reassemble.Hint) bool {
	return size >= aerithwrap.HeaderLen+minImage && hasMagic(head)
}

func (a Analyzer) Analyze(_ context.Context, obj reassemble.Object, emit reassemble.Emitter) (*reassemble.Proposal, error) {
	hdr := make([]byte, aerithwrap.HeaderLen)
	if _, err := obj.ReadAt(hdr, 0); err != nil {
		return nil, err
	}
	if !hasMagic(hdr) {
		return nil, nil
	}
	image := io.NewSectionReader(obj, aerithwrap.HeaderLen, obj.Size()-aerithwrap.HeaderLen)

	plains, pws, ok, err := a.decryptSlots(hdr, emit)
	if err != nil {
		return nil, err
	}
	if !ok {
		// Opaque: no password opens every slot. Keep the header whole.
		in, err := emit.Child(image, reassemble.Hint{Path: Image})
		if err != nil {
			return nil, err
		}
		return &reassemble.Proposal{
			Op:      aerithwrap.ID,
			Params:  aerithwrap.Params{Header: hex.EncodeToString(hdr)},
			Inputs:  []reassemble.InputSpec{in},
			Entries: []reassemble.Entry{{Input: 0, Path: Image}},
		}, nil
	}

	// Decrypted: the image first (input 0), then the twelve plaintext slots.
	imgIn, err := emit.Child(image, reassemble.Hint{Path: Image})
	if err != nil {
		return nil, err
	}
	inputs := []reassemble.InputSpec{imgIn}
	for j, pt := range plains {
		in, err := emit.Child(bytes.NewReader(pt), reassemble.Hint{Path: fmt.Sprintf("header/slot%02d", j), Synthetic: true, Data: true})
		if err != nil {
			return nil, err
		}
		inputs = append(inputs, in)
	}
	return &reassemble.Proposal{
		Op:      aerithhdr.ID,
		Params:  aerithhdr.Params{Passwords: pws},
		Inputs:  inputs,
		Entries: []reassemble.Entry{{Input: 0, Path: Image}},
	}, nil
}

// decryptSlots tries the recalled, then the listed, passwords against each of the
// twelve slots. It reports the decrypted slots and the password chosen for each
// (the first, in that order, that yields a plausible record), and whether every
// slot was opened. A password it uses is remembered for later containers.
func (a Analyzer) decryptSlots(hdr []byte, emit reassemble.Emitter) (plains [][]byte, pws []string, ok bool, err error) {
	recalled, err := emit.Recall(PasswordNote)
	if err != nil {
		return nil, nil, false, err
	}
	candidates := slices.Concat(recalled, a.Passwords)
	if len(candidates) == 0 {
		return nil, nil, false, nil
	}
	plains = make([][]byte, aerithhdr.Slots)
	pws = make([]string, aerithhdr.Slots)
	for j := 0; j < aerithhdr.Slots; j++ {
		ct := hdr[j*aerithhdr.SlotLen : (j+1)*aerithhdr.SlotLen]
		found := false
		for _, pw := range candidates {
			pt := slices.Clone(ct)
			if err := aerithhdr.Crypt(pw, pt); err != nil {
				return nil, nil, false, err
			}
			if solved(pt) {
				plains[j], pws[j], found = pt, pw, true
				break
			}
		}
		if !found {
			return nil, nil, false, nil
		}
	}
	for _, pw := range slices.Compact(slices.Sorted(slices.Values(pws))) {
		if err := emit.Remember(PasswordNote, pw); err != nil {
			return nil, nil, false, err
		}
	}
	return plains, pws, true, nil
}

// solved reports whether a decrypted slot is a plausible record: the device
// reads it as a C string, so judge the prefix up to the first NUL. A right key
// yields a long clean-ASCII field, a wrong one a NUL or a non-text byte within a
// few bytes.
func solved(b []byte) bool {
	for i, c := range b {
		if c == 0 {
			return i >= 16
		}
		if c != '\t' && c != '\n' && c != '\r' && (c < 0x20 || c >= 0x7f) {
			return false
		}
	}
	return len(b) >= 16
}
