//go:build !cgo

package deflate

import (
	"cmp"
	"context"
	"fmt"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const parallelDoc = "a stream's chunks analyzed at once"

func fingerprint(from int64) string { return cmp.Or(rankflateOffer(from), "none") }

func preflates(context.Context, reassemble.Object) bool { return false }

func tooCorrected(error) bool { return false }

// SetZlibUpTo does nothing in a build without cgo, which has no zlib.
func SetZlibUpTo(int64) (old int64) { return 0 }

func byZlib(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) { return nil, nil }

func byPreflate(_ context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, fmt.Errorf("deflate: %d bytes: a build without cgo takes only streams rankflate does, of %d bytes and up (0: none)", obj.Size(), rankflateFrom.Load())
}
