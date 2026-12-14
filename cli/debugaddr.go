package cli

import (
	"expvar"
	"fmt"
	"net"
	"net/http"
	"net/http/pprof"
	"strings"
	"sync/atomic"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// debugArchive is the archive the running command opened, for expvar's "tasks".
var debugArchive atomic.Pointer[reassemble.Archive]

func init() {
	expvar.Publish("tasks", expvar.Func(func() any {
		if a := debugArchive.Load(); a != nil {
			return a.Tasks()
		}
		return nil
	}))
}

// serveDebug serves net/http/pprof and expvar at addr, on 127.0.0.1 if it names no host: a
// running command's profiles, reached from elsewhere through an SSH tunnel. An address it
// cannot listen on is a warning: diagnostics never stop the work.
func (c *command) serveDebug(addr string) (stop func(), err error) {
	if !strings.Contains(addr, ":") {
		addr = ":" + addr
	}
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, usageError{fmt.Sprintf("--debug-addr %q: %v", addr, err)}
	}
	if host == "" {
		host = "127.0.0.1"
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(host, port))
	if err != nil {
		fmt.Fprintf(c.stderr, "debug server not started: %v\n", err)
		return func() {}, nil
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/debug/pprof/", pprof.Index)
	mux.HandleFunc("/debug/pprof/cmdline", pprof.Cmdline)
	mux.HandleFunc("/debug/pprof/profile", pprof.Profile)
	mux.HandleFunc("/debug/pprof/symbol", pprof.Symbol)
	mux.HandleFunc("/debug/pprof/trace", pprof.Trace)
	mux.Handle("/debug/vars", expvar.Handler())
	srv := &http.Server{Handler: mux}
	go srv.Serve(ln)
	fmt.Fprintf(c.stderr, "debug server on http://%s/debug/pprof/\n", ln.Addr())
	return func() { srv.Close() }, nil
}
