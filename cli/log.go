package cli

import (
	"bufio"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// logger is where a command logs: --log's file, else stderr; JSON Lines with --log-format
// json, else compactText. Records are logged with -v or --log, else only warnings and errors.
func (c *command) logger(verbose bool) (*slog.Logger, error) {
	w := c.stderr
	if c.logFile != nil {
		w = c.logFile
	}
	level := slog.LevelWarn
	if verbose || c.logFile != nil {
		level = slog.LevelInfo
	}
	switch c.logFormat {
	case "json":
		return slog.New(slog.NewJSONHandler(w, &slog.HandlerOptions{Level: level})), nil
	case "text", "":
		return slog.New(&compactText{w: w, level: level, mu: &sync.Mutex{}}), nil
	}
	return nil, usageError{fmt.Sprintf("--log-format %q: want text or json", c.logFormat)}
}

// compactText writes a record as "15:04:05 message key=value ...": slog's text handler
// spells out time= level= msg=, too wide to watch.
type compactText struct {
	w     io.Writer
	level slog.Level
	attrs []slog.Attr
	mu    *sync.Mutex
}

func (h *compactText) Enabled(_ context.Context, l slog.Level) bool { return l >= h.level }

func (h *compactText) Handle(_ context.Context, r slog.Record) error {
	var b strings.Builder
	b.WriteString(r.Time.Format(time.TimeOnly))
	if r.Level != slog.LevelInfo {
		b.WriteString(" " + r.Level.String())
	}
	b.WriteString(" " + r.Message)
	write := func(a slog.Attr) bool {
		v := a.Value.String()
		if strings.ContainsAny(v, " \t\n\"") {
			v = fmt.Sprintf("%q", v)
		}
		b.WriteString(" " + a.Key + "=" + v)
		return true
	}
	for _, a := range h.attrs {
		write(a)
	}
	r.Attrs(write)
	b.WriteByte('\n')
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := io.WriteString(h.w, b.String())
	return err
}

func (h *compactText) WithAttrs(as []slog.Attr) slog.Handler {
	return &compactText{h.w, h.level, append(append([]slog.Attr(nil), h.attrs...), as...), h.mu}
}

func (h *compactText) WithGroup(string) slog.Handler { return h }

func (c *command) status() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "status LOG",
		Short: "show how far a running command has got, from its --log",
		Long: `Show the last progress record in LOG, a running (or finished) command's --log file:
what it is working on, how far through, objects stored, peak memory and the time left.
Reads JSON Lines (--log-format json) or text.`,
	}
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 1 {
			return usageError{"status takes one LOG"}
		}
		return c.showStatus(args[0])
	})
	return cmd
}

func (c *command) showStatus(path string) error {
	f, err := os.Open(path)
	if err != nil {
		return err
	}
	defer f.Close()
	var last, phase string
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		switch line := sc.Text(); {
		case strings.Contains(line, `"msg":"progress"`), strings.Contains(line, " progress "):
			last = line
		case strings.Contains(line, `"msg":"phase"`), strings.Contains(line, " phase "):
			phase = line
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	if last == "" && phase == "" {
		return fmt.Errorf("no progress in %s yet (is it a --log file?)", path)
	}
	if last == "" {
		last = phase
	}
	var r map[string]any
	if json.Unmarshal([]byte(last), &r) != nil {
		fmt.Fprintln(c.stdout, last) // text: as it is
		return nil
	}
	fmt.Fprintln(c.stdout, describe(r))
	return nil
}

// describe reads a progress record: "ingest navi.tar.gz: 31% (12.9 of 40.8 GB), 118 objects,
// peak 9.6 GB, 6m10s in, ~13m left (as of 15:04:05)".
func describe(r map[string]any) string {
	num := func(k string) (float64, bool) { v, ok := r[k].(float64); return v, ok }
	gb := func(v float64) string { return fmt.Sprintf("%.1f", v/1e9) }
	var b strings.Builder
	fmt.Fprintf(&b, "%v", r["cmd"])
	if o, ok := r["object"].(string); ok && o != "" {
		fmt.Fprintf(&b, " %s", o)
	}
	b.WriteString(":")
	if done, ok := num("done"); ok {
		if total, ok := num("total"); ok && total > 0 {
			fmt.Fprintf(&b, " %.0f%% (%s of %s GB)", 100*done/total, gb(done), gb(total))
		}
	}
	if n, ok := num("blobs_done"); ok {
		t, _ := num("blobs")
		fmt.Fprintf(&b, ", %.0f of %.0f blobs", n, t)
	}
	if n, ok := num("objects"); ok {
		fmt.Fprintf(&b, ", %.0f objects", n)
	}
	if n, ok := num("rss"); ok {
		fmt.Fprintf(&b, ", resident %s GB", gb(n))
	}
	if n, ok := num("peak_rss"); ok {
		fmt.Fprintf(&b, ", peak %s GB", gb(n))
	}
	if s, ok := num("elapsed_s"); ok {
		fmt.Fprintf(&b, ", %s in", time.Duration(s)*time.Second)
	}
	if s, ok := num("eta_s"); ok {
		fmt.Fprintf(&b, ", ~%s left", time.Duration(s)*time.Second)
	}
	if t, ok := r["time"].(string); ok {
		if at, err := time.Parse(time.RFC3339Nano, t); err == nil {
			fmt.Fprintf(&b, " (as of %s)", at.Format(time.TimeOnly))
		}
	}
	return b.String()
}

func (c *command) stats() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "stats [--json]",
		Short: "what the store holds, and what dedup, decomposition and deltas save",
		Long: `Report from the store's index, reading no blob: what refs name against what the store
takes on disk, recipes by op, what pack's deltas save, synthetic objects, what gc would
sweep, and objects still lacking aliases. --json prints it as one JSON object.`,
	}
	asJSON := cmd.Flags().Bool("json", false, "print as JSON")
	cmd.RunE = c.run(func(args []string) error {
		if len(args) != 0 {
			return usageError{"stats takes no arguments"}
		}
		_, a, err := c.open()
		if err != nil {
			return err
		}
		s, err := a.Stats(c.ctx)
		if err != nil {
			return err
		}
		if *asJSON {
			e := json.NewEncoder(c.stdout)
			e.SetIndent("", "  ")
			return e.Encode(s)
		}
		printStats(c.stdout, s)
		return nil
	})
	return cmd
}

func printStats(w io.Writer, s reassemble.Stats) {
	gb := func(n int64) string { return fmt.Sprintf("%.2f GB", float64(n)/1e9) }
	fmt.Fprintf(w, "refs        %d, naming %s\n", s.Refs, gb(s.RefBytes))
	if s.Stored >= 0 {
		fmt.Fprintf(w, "on disk     %s for %s of blobs (%d), %.0f%% of what refs name saved\n", gb(s.Stored), gb(s.BlobBytes), s.Blobs, 100*s.Saved())
	} else {
		fmt.Fprintf(w, "blobs       %s (%d)\n", gb(s.BlobBytes), s.Blobs)
	}
	fmt.Fprintf(w, "objects     %d, %d synthetic (%d blobs, %s on disk)\n", s.Objects, s.Synthetic, s.SyntheticBlobs, gb(s.SyntheticStored))
	d := s.Deltas
	fmt.Fprintf(w, "deltas      %d: %s kept as %s", d.Count, gb(d.Targets), gb(d.Bytes))
	if d.Stored > 0 {
		fmt.Fprintf(w, " (%s on disk)", gb(d.Stored))
	}
	fmt.Fprintln(w)
	fmt.Fprintf(w, "gc          would sweep %d objects, %s of blobs\n", s.GC.Swept, gb(s.GC.Trashed))
	t := s.Trash
	fmt.Fprintf(w, "trash       %s on disk: %d blobs, %d recipes", gb(t.Stored), t.Blobs, t.Recipes)
	if !t.Oldest.IsZero() {
		fmt.Fprintf(w, ", since %s", t.Oldest.Format(time.DateOnly))
	}
	fmt.Fprintln(w)
	if s.Left > 0 {
		fmt.Fprintf(w, "left        %s on disk in %d files of no record, for sweep\n", gb(s.LeftBytes), s.Left)
	}
	fmt.Fprintf(w, "backlog     %d blobs pack has not been through, %d objects lacking aliases, %d provisional recipes (%s kept for them)\n",
		s.Unpacked, s.NoAliases, s.Provisional, gb(s.ProvisionalHeld))
	ops := make([]string, 0, len(s.Recipes))
	for op := range s.Recipes {
		ops = append(ops, op)
	}
	slices.SortFunc(ops, func(x, y string) int { return cmp.Compare(s.Recipes[y].Bytes, s.Recipes[x].Bytes) })
	fmt.Fprintln(w, "recipes by op (targets' bytes):")
	for _, op := range ops {
		fmt.Fprintf(w, "  %-18s %7d  %s\n", op, s.Recipes[op].Recipes, gb(s.Recipes[op].Bytes))
	}
}
