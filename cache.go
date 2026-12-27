package reassemble

import (
	"container/list"
	"sync"
)

// DefaultRangeCache bounds the memory an archive keeps between range reads (WithRangeCache).
const DefaultRangeCache = 256 << 20

// WithRangeCache bounds the memory an archive keeps from one range read for the next
// (DefaultRangeCache; 0: nothing kept): objects' parsed range tables, and what ops keep
// through Cacher, such as preflate's rebuilt frames. Neighbouring reads, a resumed download's
// or a torrent peer's, then share a frame's rebuild. What it holds is checked against the
// object's range table on its way out, as a fresh build is.
func WithRangeCache(bytes int64) Option { return func(a *Archive) { a.cache.max = bytes } }

// Cache is memory a Ranged op may keep from one BuildRange for the next: frames it rebuilt,
// plans it made. Values are shared and must not be changed once put.
type Cache interface {
	Get(key string) (any, bool)
	// Put keeps v, of about size bytes, under key, dropping the least recently used to make
	// room; one too large to keep is not kept.
	Put(key string, v any, size int64)
}

// Cacher is an Env with a Cache: what BuildRange gets in a range read through an archive.
// Its keys need only tell apart what one recipe's op keeps (a frame's number, "index"): the
// archive scopes them to the recipe.
type Cacher interface {
	Cache() Cache
}

// lru is a Cache bounded by the sizes put in it.
type lru struct {
	mu    sync.Mutex
	max   int64
	bytes int64
	order list.List // *entry, most recent first
	m     map[string]*list.Element
}

type entry struct {
	key  string
	v    any
	size int64
}

func (c *lru) Get(key string) (any, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[key]
	if !ok {
		return nil, false
	}
	c.order.MoveToFront(e)
	return e.Value.(*entry).v, true
}

func (c *lru) Put(key string, v any, size int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if size > c.max/2 { // one value would push out nearly everything else
		return
	}
	if c.m == nil {
		c.m = map[string]*list.Element{}
	}
	if e, ok := c.m[key]; ok {
		c.bytes -= e.Value.(*entry).size
		c.order.Remove(e)
	}
	c.m[key] = c.order.PushFront(&entry{key, v, size})
	c.bytes += size
	for c.bytes > c.max {
		e := c.order.Back()
		old := e.Value.(*entry)
		c.order.Remove(e)
		delete(c.m, old.key)
		c.bytes -= old.size
	}
}

func (c *lru) clear() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.m, c.bytes = nil, 0
	c.order.Init()
}

// scoped is a Cache under a prefix: one recipe's share of the archive's.
type scoped struct {
	c      *lru
	prefix string
}

func (s scoped) Get(key string) (any, bool)        { return s.c.Get(s.prefix + key) }
func (s scoped) Put(key string, v any, size int64) { s.c.Put(s.prefix+key, v, size) }

// rangeEnv is the Env a Ranged op's BuildRange gets from an archive: the archive's, with the
// range cache scoped to the recipe built (its ID names its op, version, params and inputs).
type rangeEnv struct {
	*Archive
	cache Cache
}

func (e rangeEnv) Cache() Cache { return e.cache }

// rangeEnvOf is the Env for building a range of n.
func (a *Archive) rangeEnvOf(n *node) Env {
	if a.cache.max <= 0 {
		return a
	}
	id, err := n.recipeID()
	if err != nil {
		return a
	}
	return rangeEnv{a, scoped{&a.cache, "recipe/" + id.String() + "/"}}
}

// recipeID is a node's recipe's ID: encoding a recipe of thousands of inputs to hash it
// was an eighth of a range read's time.
type recipeID struct {
	once sync.Once
	id   Hash
	err  error
}

func (n *node) recipeID() (Hash, error) {
	if n.rid == nil {
		return n.recipe.ID()
	}
	n.rid.once.Do(func() { n.rid.id, n.rid.err = n.recipe.ID() })
	return n.rid.id, n.rid.err
}

// CacheOf is env's Cache, if it has one.
func CacheOf(env Env) (Cache, bool) {
	if c, ok := env.(Cacher); ok {
		return c.Cache(), true
	}
	return nil, false
}
