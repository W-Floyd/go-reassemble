package celzx

import (
	"bytes"
	"encoding/binary"
)

// Pack compresses plain as a ROM has it, greedily: for tests, which have no ROM.
func Pack(plain []byte, align bool) []byte {
	kind := verbatim
	if align {
		kind = aligned
	}
	n := (len(plain) + blockLen - 1) / blockLen
	z := make([]byte, 3*(n+1))
	putU24(z, 0, len(plain))
	for i := range n {
		text := bytes.Clone(plain[i*blockLen : min(len(plain), (i+1)*blockLen)])
		calls(text, true)
		var f finder
		f.reset(text)
		reps := [3]int{1, 1, 1}
		var toks []token
		for at := 0; at < len(text); {
			ms, longest := f.matches(nil, at, reps)
			if longest < 3 {
				toks = append(toks, token{lit: text[at]})
				at++
				continue
			}
			for _, m := range ms {
				if m.n == longest {
					toks = append(toks, token{n: m.n, off: m.off, slot: m.slot})
					if m.slot >= 0 {
						reps[m.slot], reps[0] = reps[0], m.off
					} else {
						reps = [3]int{m.off, reps[0], reps[1]}
					}
					break
				}
			}
			at += longest
		}
		s := build(kind, toks)
		if stored := store(text); len(stored) < len(s) {
			s = stored
		}
		z = appendHeader(z, len(text), len(s))
		z = append(z, s...)
		putU24(z, i+1, len(z))
	}
	return z
}

// store is the stream of text stored.
func store(text []byte) []byte {
	w := &bitWriter{}
	w.bits(1, 1)
	w.bits(e8Size>>16, 16)
	w.bits(e8Size&0xffff, 16)
	w.bits(3, 3)
	w.bits(len(text), 24)
	z := w.finish()
	for range 3 {
		z = binary.LittleEndian.AppendUint32(z, 1)
	}
	return append(z, text...)
}

func appendHeader(z []byte, text, packed int) []byte {
	for _, v := range []int{16, text, packed, text} {
		z = binary.LittleEndian.AppendUint32(z, uint32(v))
	}
	return z
}
