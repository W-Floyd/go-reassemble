//go:build !unix

package reassemble

import "time"

// processCPU is not known here: alias workers at ingest run unthrottled.
func processCPU() (time.Duration, bool) { return 0, false }
