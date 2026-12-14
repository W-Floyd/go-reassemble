package cli

import (
	"fmt"
	"slices"
	"strings"

	reassemble "github.com/W-Floyd/go-reassemble"
)

// A tunable is a parameter whose best value depends on the machine: set with -tune
// NAME=VALUE (or $REASSEMBLE_TUNE), measured with benchmark NAME.
type tunable struct {
	name, doc, def string
	option         func(v string) (reassemble.Option, error)
}

var tunables = []tunable{
	{"wide-hash", "objects this size and larger are hashed across cores, smaller ones one core each; 0: all on one core", "1G",
		func(v string) (reassemble.Option, error) {
			if v == "0" {
				return reassemble.WithWideHash(0), nil
			}
			n, err := parseSize(v)
			return reassemble.WithWideHash(n), err
		}},
}

// parseTune reads NAME=VALUE pairs, comma-separated, into the options they set; a later
// setting of a name wins.
func parseTune(specs ...string) ([]reassemble.Option, error) {
	set := map[string]reassemble.Option{}
	var order []string
	for _, spec := range specs {
		for _, kv := range strings.Split(spec, ",") {
			if kv = strings.TrimSpace(kv); kv == "" {
				continue
			}
			name, v, ok := strings.Cut(kv, "=")
			if !ok {
				return nil, fmt.Errorf("-tune %q: want NAME=VALUE", kv)
			}
			i := slices.IndexFunc(tunables, func(t tunable) bool { return t.name == name })
			if i < 0 {
				return nil, fmt.Errorf("-tune: no tunable %q (%s)", name, tunableNames())
			}
			o, err := tunables[i].option(v)
			if err != nil {
				return nil, fmt.Errorf("-tune %s: %w", name, err)
			}
			if _, ok := set[name]; !ok {
				order = append(order, name)
			}
			set[name] = o
		}
	}
	opts := make([]reassemble.Option, len(order))
	for i, n := range order {
		opts[i] = set[n]
	}
	return opts, nil
}

func tunableNames() string {
	names := make([]string, len(tunables))
	for i, t := range tunables {
		names[i] = t.name
	}
	return strings.Join(names, ", ")
}
