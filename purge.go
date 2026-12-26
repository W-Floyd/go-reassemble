package reassemble

import "github.com/W-Floyd/go-reassemble/internal/purge"

// destroyer is a Store that can destroy what it stores, which only this file may ask of it:
// every other deletion goes to trash.
type destroyer interface {
	// DestroyProven destroys h's bytes, once that is durable: they were kept only to prove
	// the recipe that has just built them, their source not the store's.
	DestroyProven(p purge.Permit, h Hash) error
}

// destroyProven is destroyer.DestroyProven, or for a store without it, TrashBlob; it reports
// whether the bytes are destroyed.
func (a *Archive) destroyProven(h Hash) (bool, error) {
	if d, ok := a.store.(destroyer); ok {
		return true, d.DestroyProven(purge.Grant(), h)
	}
	return false, a.store.TrashBlob(h, ReasonDecomposed)
}
