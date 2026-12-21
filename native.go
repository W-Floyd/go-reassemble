package reassemble

import "sync"

// Native is memory held outside the Go heap, which the runtime's figures leave out: Live as
// counted by the code holding it, Charged what budgets charge for it by estimate.
type Native struct{ Live, Charged int64 }

var (
	nativeMu     sync.Mutex
	nativeGauges []func() Native
)

// RegisterNative adds f's memory to what progress and Status report as native: a package
// whose C or Rust code allocates registers it once.
func RegisterNative(f func() Native) {
	nativeMu.Lock()
	nativeGauges = append(nativeGauges, f)
	nativeMu.Unlock()
}

func nativeMemory() Native {
	nativeMu.Lock()
	fs := nativeGauges
	nativeMu.Unlock()
	var n Native
	for _, f := range fs {
		g := f()
		n.Live += g.Live
		n.Charged += g.Charged
	}
	return n
}
