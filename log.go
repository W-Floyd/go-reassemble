package reassemble

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"strings"
)

// WithLogger sends what the archive logs to l: what analyzers tried and why they were
// rejected, as messages, and records with fields for long work ("progress", "phase").
func WithLogger(l *slog.Logger) Option {
	return func(a *Archive) {
		a.log = l
		a.logf = func(format string, args ...any) { l.Info(fmt.Sprintf(format, args...)) }
	}
}

// WithLog receives what WithLogger would, as lines: a record's message, then its fields as
// key=value.
func WithLog(logf func(format string, args ...any)) Option {
	return func(a *Archive) {
		a.log = slog.New(lineHandler{logf: logf})
		a.logf = logf // as given: callers match the format
	}
}

// LogOf is the logger of the archive whose task ctx carries, for an analyzer to say what it
// did that its proposal does not show; outside any task, one that discards.
func LogOf(ctx context.Context) *slog.Logger {
	if t := TaskOf(ctx); t != nil && t.a.log != nil {
		return t.a.log
	}
	return discardLog
}

var discardLog = slog.New(slog.NewTextHandler(io.Discard, &slog.HandlerOptions{Level: slog.LevelError + 1}))

// lineHandler hands each record to a printf-style function as one line.
type lineHandler struct {
	logf  func(format string, args ...any)
	attrs []slog.Attr
}

func (lineHandler) Enabled(context.Context, slog.Level) bool { return true }

func (h lineHandler) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Message)
	write := func(a slog.Attr) bool {
		fmt.Fprintf(&b, " %s=%v", a.Key, a.Value)
		return true
	}
	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(write)
	h.logf("%s", b.String())
	return nil
}

func (h lineHandler) WithAttrs(as []slog.Attr) slog.Handler {
	return lineHandler{h.logf, append(append([]slog.Attr(nil), h.attrs...), as...)}
}

func (h lineHandler) WithGroup(string) slog.Handler { return h }
