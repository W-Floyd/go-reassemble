//go:build js

package main

import (
	"strings"
	"syscall/js"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// web gives the page reassembleRoundTrip(name, Uint8Array), a promise of a report. The work
// is on a goroutine: a js.Func that blocks deadlocks the event loop.
func web(a *reassemble.Archive) {
	js.Global().Set("reassembleRoundTrip", js.FuncOf(func(_ js.Value, args []js.Value) any {
		name, data := args[0].String(), make([]byte, args[1].Length())
		js.CopyBytesToGo(data, args[1])
		var run js.Func
		run = js.FuncOf(func(_ js.Value, p []js.Value) any {
			go func() {
				defer run.Release()
				r, err := roundTrip(a, name, data)
				if err != nil {
					p[1].Invoke(err.Error())
					return
				}
				var b strings.Builder
				b.WriteString("ok " + name + " " + r.hash.String() + "\ningest " + r.ingest.String() + ", rebuild " + r.build.String() + "\n")
				if err := summary(&b, a); err != nil {
					p[1].Invoke(err.Error())
					return
				}
				p[0].Invoke(b.String())
			}()
			return nil
		})
		return js.Global().Get("Promise").New(run)
	}))
	select {}
}
