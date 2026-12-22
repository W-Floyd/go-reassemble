package main

import (
	"crypto/sha256"
	"fmt"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// Adjustment, after Courgette: pair the new file's classes and members with the old file's,
// and write the new text with the old names, so that a renamed class reads the same in both.
// The rename table goes with the text; assembling applies it, so pairing is never frozen.

type matchStats struct {
	oldClasses, newClasses, pairedClasses int
	newMembers, pairedMembers             int
	rounds                                int
}

type sideInfo struct {
	d   *dex
	def map[string]int // defined class descriptor -> index in d.classes
}

func newSide(d *dex) *sideInfo {
	s := &sideInfo{d: d, def: map[string]int{}}
	for i, c := range d.classes {
		s.def[d.realType(c.typ)] = i
	}
	d.definer("", "") // build the definer tables
	return s
}

// abstract names every defined class "?" or, once paired, its pair's shared token, and every
// defined member "?".
func (s *sideInfo) abstract(token map[string]string) {
	n := &naming{types: map[string]string{}, members: map[string]string{}}
	for desc := range s.def {
		if t, ok := token[desc]; ok {
			n.types[desc] = t
		} else {
			n.types[desc] = "L?;"
		}
	}
	for desc, set := range s.d.defs {
		for k := range set {
			n.members[desc+"->"+k] = "?"
		}
	}
	s.d.setNaming(n)
}

func hashOf(s string) string {
	h := sha256.Sum256([]byte(s))
	return string(h[:12])
}

func (s *sideInfo) bodyHash(m classMember) string {
	if m.code == 0 {
		return "-"
	}
	return hashOf(s.d.body(s.d.insnsAt(m.code)))
}

// fingerprint of class i at a tier: 0 everything, 1 without method bodies, 2 the strings
// its code loads.
func (s *sideInfo) fingerprint(i, tier int) string {
	d, c := s.d, s.d.classes[i]
	if tier == 2 {
		var lits []string
		for _, m := range c.methods {
			if m.code == 0 {
				continue
			}
			for _, l := range strings.Split(d.body(d.insnsAt(m.code)), "\n") {
				if _, lit, ok := strings.Cut(l, `, "`); ok && strings.Contains(l, "const-string") {
					lits = append(lits, lit)
				}
			}
		}
		if len(lits) == 0 {
			return ""
		}
		slices.Sort(lits)
		return hashOf(strings.Join(slices.Compact(lits), "\n"))
	}
	var parts []string
	for _, f := range c.fields {
		ff := d.fields[f.idx]
		parts = append(parts, fmt.Sprintf("F%d %v %s", f.access, f.static, d.typeName(uint32(ff.typ))))
	}
	for _, m := range c.methods {
		mm := d.methods[m.idx]
		l := fmt.Sprintf("M%d %s", m.access, d.protoText(uint32(mm.typ)))
		if tier == 0 {
			l += " " + s.bodyHash(m)
		}
		parts = append(parts, l)
	}
	slices.Sort(parts)
	head := fmt.Sprintf("%d %s|", c.access, d.typeName(c.super))
	for _, t := range c.ifaces {
		head += d.typeName(t)
	}
	return hashOf(head + "\n" + strings.Join(parts, "\n"))
}

func simpleLen(desc string) int {
	name := strings.TrimSuffix(strings.TrimPrefix(desc, "L"), ";")
	return len(name) - strings.LastIndexByte(name, '/') - 1
}

type pairing struct {
	o, n          *sideInfo
	newOf, oldOf  map[string]string // old desc -> new desc, and back
	tokO, tokN    map[string]string
	members       map[string]string // new definer->key -> old member name
	pairedMembers int
}

func (p *pairing) pair(o, n string) {
	t := "L#" + strconv.Itoa(len(p.newOf)) + ";"
	p.newOf[o], p.oldOf[n] = n, o
	p.tokO[o], p.tokN[n] = t, t
}

func matchDex(od, nd *dex) (*pairing, matchStats) {
	p := &pairing{o: newSide(od), n: newSide(nd), newOf: map[string]string{}, oldOf: map[string]string{},
		tokO: map[string]string{}, tokN: map[string]string{}, members: map[string]string{}}
	var st matchStats
	st.oldClasses, st.newClasses = len(od.classes), len(nd.classes)
	// Names kept by the shrinker are long; short ones are reassigned per release.
	for desc := range p.n.def {
		if _, ok := p.o.def[desc]; ok && simpleLen(desc) > 3 {
			p.pair(desc, desc)
		}
	}
	for tier := 0; tier < 3; {
		st.rounds++
		p.o.abstract(p.tokO)
		p.n.abstract(p.tokN)
		group := func(s *sideInfo, paired map[string]string) map[string][]string {
			g := map[string][]string{}
			for desc, i := range s.def {
				if _, ok := paired[desc]; ok {
					continue
				}
				if f := s.fingerprint(i, tier); f != "" {
					g[f] = append(g[f], desc)
				}
			}
			return g
		}
		go_, gn := group(p.o, p.newOf), group(p.n, p.oldOf)
		made := 0
		for f, os := range go_ {
			if ns := gn[f]; len(os) == 1 && len(ns) == 1 {
				p.pair(os[0], ns[0])
				made++
			}
		}
		if made > 0 {
			tier = 0
		} else {
			tier++
		}
	}
	st.pairedClasses = len(p.newOf)
	p.o.abstract(p.tokO)
	p.n.abstract(p.tokN)
	for o, n := range p.newOf {
		p.pairMembers(p.o.d.classes[p.o.def[o]], p.n.d.classes[p.n.def[n]], n)
	}
	for _, c := range nd.classes {
		st.newMembers += len(c.fields) + len(c.methods)
	}
	st.pairedMembers = p.pairedMembers
	od.setNaming(nil)
	nd.setNaming(nil)
	return p, st
}

type memb struct {
	m       classMember
	name    string
	key     string // real name and signature
	sig     string // abstract signature
	body    string
	matched bool
}

func (p *pairing) pairMembers(oc, nc class, ndesc string) {
	list := func(s *sideInfo, c class, method bool) []*memb {
		var out []*memb
		ms := c.fields
		if method {
			ms = c.methods
		}
		for _, m := range ms {
			x := &memb{m: m}
			if method {
				mm := s.d.methods[m.idx]
				x.name, x.key = s.d.strings[mm.name], s.d.memberKey(mm, true)
				x.sig = fmt.Sprintf("%d %s", m.access, s.d.protoText(uint32(mm.typ)))
				x.body = s.bodyHash(m)
			} else {
				ff := s.d.fields[m.idx]
				x.name, x.key = s.d.strings[ff.name], s.d.memberKey(ff, false)
				x.sig = fmt.Sprintf("%d %s", m.access, s.d.typeName(uint32(ff.typ)))
			}
			out = append(out, x)
		}
		return out
	}
	for _, method := range []bool{true, false} {
		os, ns := list(p.o, oc, method), list(p.n, nc, method)
		match := func(a, b *memb) {
			a.matched, b.matched = true, true
			if a.name != b.name {
				p.members[ndesc+"->"+b.key] = a.name
			}
			p.pairedMembers++
		}
		// Unique by key, then in order within a key.
		for _, key := range []func(*memb) string{
			func(x *memb) string { return x.sig + "|" + x.body },
			func(x *memb) string { return x.sig + "|" + x.name },
			func(x *memb) string { return x.sig },
		} {
			g := map[string][2][]*memb{}
			for _, x := range os {
				if !x.matched {
					e := g[key(x)]
					e[0] = append(e[0], x)
					g[key(x)] = e
				}
			}
			for _, x := range ns {
				if !x.matched {
					e := g[key(x)]
					e[1] = append(e[1], x)
					g[key(x)] = e
				}
			}
			for _, e := range g {
				if len(e[0]) == 1 && len(e[1]) == 1 {
					match(e[0][0], e[1][0])
				}
			}
		}
		g := map[string][2][]*memb{}
		for _, x := range os {
			if !x.matched {
				e := g[x.sig]
				e[0] = append(e[0], x)
				g[x.sig] = e
			}
		}
		for _, x := range ns {
			if !x.matched {
				e := g[x.sig]
				e[1] = append(e[1], x)
				g[x.sig] = e
			}
		}
		for _, e := range g {
			for i := range min(len(e[0]), len(e[1])) {
				match(e[0][i], e[1][i])
			}
		}
	}
}

// naming is the new file's rename table: old names for paired classes and members, then
// fresh names for whatever would then read the same as something else.
func (p *pairing) naming() *naming {
	d := p.n.d
	n := &naming{types: map[string]string{}, members: map[string]string{}}
	for nd, od := range p.oldOf {
		if nd != od {
			n.types[nd] = od
		}
	}
	for k, v := range p.members {
		n.members[k] = v
	}
	fresh := 0
	for range 10 {
		d.setNaming(n)
		changed := false
		seen := map[string]bool{}
		for i := range d.types {
			desc := d.realType(uint32(i))
			t := d.mapType(desc)
			if seen[t] {
				base := strings.TrimLeft(desc, "[")
				if _, def := p.n.def[base]; def {
					fresh++
					n.types[base] = fmt.Sprintf("L~%d;", fresh)
					changed = true
				}
			}
			seen[t] = true
		}
		for _, method := range []bool{false, true} {
			seen := map[string]bool{}
			pool := d.fields
			if method {
				pool = d.methods
			}
			for i, m := range pool {
				t := d.fieldText(uint32(i))
				if method {
					t = d.methodText(uint32(i))
				}
				if seen[t] {
					key := d.memberKey(m, method)
					if def := d.definer(d.realType(uint32(m.class)), key); def != "" {
						fresh++
						n.members[def+"->"+key] = d.memberName(m, method) + "~" + strconv.Itoa(fresh)
						changed = true
					}
				}
				seen[t] = true
			}
		}
		if !changed {
			break
		}
	}
	d.setNaming(nil)
	return n
}

func (n *naming) table() string {
	var l []string
	for k, v := range n.types {
		l = append(l, "T\t"+k+"\t"+v)
	}
	for k, v := range n.members {
		l = append(l, "M\t"+k+"\t"+v)
	}
	sort.Strings(l)
	return strings.Join(l, "\n") + "\n"
}

func parseTable(s string) (*naming, error) {
	n := &naming{types: map[string]string{}, members: map[string]string{}}
	for _, l := range strings.Split(s, "\n") {
		if l == "" {
			continue
		}
		f := strings.SplitN(l, "\t", 3)
		if len(f) != 3 {
			return nil, fmt.Errorf("bad rename line %q", l)
		}
		switch f[0] {
		case "T":
			n.types[f[1]] = f[2]
		case "M":
			n.members[f[1]] = f[2]
		}
	}
	return n, nil
}
