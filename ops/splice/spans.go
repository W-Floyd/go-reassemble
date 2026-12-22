package splice

import (
	"errors"
	"io"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// FromSpans is Analyze for a container whose Stream can also walk it in place: walk reports
// obj's spans as Stream does, and the proposal is of what streaming would have stored.
func FromSpans(obj reassemble.Object, emit reassemble.Emitter, walk func(span func(reassemble.Span) error) error) (*reassemble.Proposal, error) {
	var b Builder
	inputs := map[*reassemble.Entry]int{} // those with bytes
	if err := walk(func(s reassemble.Span) error {
		switch m := s.Member; {
		case m == nil:
			p := make([]byte, s.Len)
			if n, err := obj.ReadAt(p, s.Off); int64(n) < s.Len {
				return errors.Join(err, io.ErrUnexpectedEOF)
			}
			b.Literal(p)
		case s.Len > 0:
			in := emit.ChildAsync(io.NewSectionReader(obj, s.Off, s.Len), reassemble.Hint{Path: m.Path, Kind: m.Kind})
			inputs[m] = b.Pending(in, s.Len)
			b.Entry(inputs[m], *m)
		default:
			if i, ok := inputs[s.Link]; ok {
				inputs[m] = i
				b.Entry(i, *m)
			} else {
				b.Empty(m.Path, m.Mode)
			}
		}
		return nil
	}); err != nil {
		return nil, err
	}
	return b.Finish(emit)
}
