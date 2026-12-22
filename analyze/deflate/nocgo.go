//go:build !cgo

package deflate

import (
	"context"
	"fmt"

	reassemble "github.com/W-Floyd/go-reassemble"
)

const parallelDoc = "a stream's chunks analyzed at once"

// fingerprint has RankflateFrom: a stream left opaque for being under it is tried again once
// it is lowered.
func fingerprint() string { return fmt.Sprintf("rankflate-only-%d", RankflateFrom) }

func preflates(context.Context, reassemble.Object) bool { return false }

func byZlib(reassemble.Object, reassemble.Emitter) (*reassemble.Proposal, error) { return nil, nil }

func byPreflate(_ context.Context, obj reassemble.Object, _ reassemble.Emitter) (*reassemble.Proposal, error) {
	return nil, fmt.Errorf("deflate: %d bytes: a build without cgo takes only streams rankflate does, of %d bytes and up (0: none)", obj.Size(), RankflateFrom)
}
