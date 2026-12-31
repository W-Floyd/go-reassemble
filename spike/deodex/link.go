package main

import "strings"

const (
	accPrivate   = 2
	accProtected = 4
	accPublic    = 1
	accStatic    = 8
	accInterface = 0x200
)

type slot struct {
	key    string // name and prototype
	class  *class
	access uint32
}

type class struct {
	name    string
	super   *class
	iface   bool
	ifaces  []*class // direct ones, then theirs
	depth   int
	vtable  []*slot
	virt    map[string]int // index of each virtual method it declares, or has of an interface
	own     []string       // an interface's methods
	fields  map[string]int // offset of each instance field it declares
	ftypes  map[int]string // by offset
	size    int
	broken  bool // something above it is not on the class path
	linking bool
}

// world is the classes of a class path: the boot class path's, and one file's own.
type world struct {
	boot *world
	defs map[string]def
	done map[string]*class
	pkg  bool // a package-private method is not overridden from another package
}

type def struct {
	d *dexFile
	c *classDef
}

func newWorld(boot *world, pkg bool, files ...*dexFile) *world {
	w := &world{boot: boot, defs: map[string]def{}, done: map[string]*class{}, pkg: pkg}
	for _, d := range files {
		for _, c := range d.classes {
			if _, ok := w.defs[c.name]; !ok {
				w.defs[c.name] = def{d, c}
			}
		}
	}
	for n := range w.defs {
		w.find(n)
	}
	return w
}

func (w *world) find(name string) *class {
	if w.boot != nil {
		if c := w.boot.done[name]; c != nil {
			return c
		}
	}
	if c, ok := w.done[name]; ok {
		return c
	}
	df, ok := w.defs[name]
	if !ok {
		return nil
	}
	c := &class{name: name, iface: df.c.access&accInterface != 0, virt: map[string]int{}, fields: map[string]int{}, ftypes: map[int]string{}, size: 8}
	w.done[name] = c
	w.link(c, df)
	return c
}

func pkgOf(n string) string { return n[:strings.LastIndexByte(n, '/')+1] }

// link lays c out as Dalvik does: createVtable, insertMethodStubs, computeFieldOffsets.
func (w *world) link(c *class, df def) {
	d := df.d
	if df.c.super != "" {
		if c.super = w.find(df.c.super); c.super == nil || c.super.broken {
			c.broken = true
		}
	}
	for _, n := range df.c.ifaces {
		i := w.find(n)
		if i == nil {
			c.broken = true
			continue
		}
		c.broken = c.broken || i.broken
		c.ifaces = append(append(c.ifaces, i), i.ifaces...)
	}
	if s := c.super; s != nil {
		c.depth, c.size = s.depth+1, s.size
		c.vtable = append([]*slot(nil), s.vtable...)
	}
	if c.iface {
		for i, m := range df.c.virtual {
			k := d.methods[m.id].key()
			c.virt[k] = i
			c.own = append(c.own, k)
		}
		return
	}
	inherited := len(c.vtable)
	for _, m := range df.c.virtual {
		s := &slot{d.methods[m.id].key(), c, m.access}
		at := -1
		for i, o := range c.vtable[:inherited] {
			if o.key == s.key && (!w.pkg || o.access&(accPublic|accProtected) != 0 || pkgOf(o.class.name) == pkgOf(c.name)) {
				at = i
				break
			}
		}
		if at < 0 {
			at = len(c.vtable)
			c.vtable = append(c.vtable, s)
		} else {
			c.vtable[at] = s
		}
		c.virt[s.key] = at
	}
	have := map[string]bool{}
	if len(c.ifaces) > 0 {
		for _, s := range c.vtable {
			have[s.key] = true
		}
	}
	for _, i := range c.ifaces {
		for _, k := range i.own {
			if !have[k] {
				have[k] = true
				c.virt[k] = len(c.vtable)
				c.vtable = append(c.vtable, &slot{k, i, accPublic})
			}
		}
	}

	f := make([]member, len(df.c.ifields))
	for i, m := range df.c.ifields {
		f[i] = d.fields[m.id]
	}
	ref := func(m member) bool { return m.typ[0] == 'L' || m.typ[0] == '[' }
	wide := func(m member) bool { return m.typ[0] == 'J' || m.typ[0] == 'D' }
	at := c.size
	set := func(m member, n int) {
		c.fields[m.name+":"+m.typ] = at
		c.ftypes[at] = m.typ
		at += n
	}
	// swap brings the last field that is one of these before i, looking down from *j.
	swap := func(i int, j *int, is func(member) bool) bool {
		for *j > i {
			k := *j
			*j--
			if is(f[k]) {
				f[i], f[k] = f[k], f[i]
				return true
			}
		}
		return false
	}
	i, j := 0, len(f)-1
	for ; i < len(f); i++ {
		if !ref(f[i]) && !swap(i, &j, ref) {
			break
		}
		set(f[i], 4)
	}
	if i < len(f) && at&4 != 0 {
		j = len(f) - 1
		if !wide(f[i]) || swap(i, &j, func(m member) bool { return !wide(m) }) {
			set(f[i], 4)
			i++
		} else {
			at += 4
		}
	}
	for j = len(f) - 1; i < len(f); i++ {
		if !wide(f[i]) {
			swap(i, &j, wide)
		}
		if wide(f[i]) {
			set(f[i], 8)
		} else {
			set(f[i], 4)
		}
	}
	c.size = at
}

func (c *class) method(key string) (int, bool) {
	for ; c != nil; c = c.super {
		if i, ok := c.virt[key]; ok {
			return i, true
		}
	}
	return 0, false
}

func (c *class) field(key string) (int, bool) {
	for ; c != nil; c = c.super {
		if o, ok := c.fields[key]; ok {
			return o, true
		}
	}
	return 0, false
}

func (c *class) fieldAt(off int) string {
	for ; c != nil; c = c.super {
		if t, ok := c.ftypes[off]; ok {
			return t
		}
	}
	return ""
}

func (c *class) under(s *class) bool {
	for ; c != nil; c = c.super {
		if c == s {
			return true
		}
	}
	return false
}
