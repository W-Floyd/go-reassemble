package reassemble

import (
	"cmp"
	"context"
	"slices"
	"sync"
)

// Partial is what an ingest has got of an object so far: the files found in it, and in those it
// is still working on, before there is a recipe to say so. Its methods are safe at any time, from
// any goroutine; those of a nil one do nothing.
type Partial struct {
	mu   *sync.Mutex // of all under one root
	d    Digests     // Size alone until done
	done bool
	kids map[string]*Partial // by path; nil once done: its recipe has them
}

// PartialMember is a file found so far in an object being ingested.
type PartialMember struct {
	Path string
	Size int64
	// ID is the zero Hash until it is stored. The store shows it to others from the ingest's next
	// commit, about a second later.
	ID Hash
	// Holds is how many files are found in it so far, if it is not stored.
	Holds int
}

type partialKey struct{}

// TrackPartial is ctx for one Ingest, which keeps what it has got in the Partial.
func TrackPartial(ctx context.Context) (context.Context, *Partial) {
	p := &Partial{mu: new(sync.Mutex)}
	return context.WithValue(ctx, partialKey{}, p), p
}

func partialOf(ctx context.Context) *Partial {
	p, _ := ctx.Value(partialKey{}).(*Partial)
	return p
}

// Members are the files found so far in the one at path, each step a member of the one before; p
// itself, if none. ok is false if there is no such file, or it, or one it is in, is stored: self is
// that one then, with its ID.
func (p *Partial) Members(path ...string) (self PartialMember, ms []PartialMember, ok bool) {
	if p == nil {
		return self, nil, false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, s := range path {
		if p.done {
			break
		}
		if p = p.kids[s]; p == nil {
			return self, nil, false
		}
		self.Path = s
	}
	self = p.member(self.Path)
	if p.done {
		return self, nil, false
	}
	ms = make([]PartialMember, 0, len(p.kids))
	for s, k := range p.kids {
		ms = append(ms, k.member(s))
	}
	slices.SortFunc(ms, func(a, b PartialMember) int { return cmp.Compare(a.Path, b.Path) })
	return self, ms, true
}

func (p *Partial) member(path string) PartialMember {
	return PartialMember{Path: path, Size: p.d.Size, ID: p.d.ID, Holds: len(p.kids)}
}

// partialChild is ctx for the ingest of a member at path of what ctx is ingesting, size bytes, 0
// if not known. end is told how it went: a member that failed is no longer one.
func partialChild(ctx context.Context, path string, size int64) (_ context.Context, end func(Digests, error)) {
	p := partialOf(ctx)
	if p == nil {
		return ctx, func(Digests, error) {}
	}
	k := &Partial{mu: p.mu, d: Digests{Size: size}}
	p.mu.Lock()
	if p.done || path == "" { // tried again after, or data
		k = nil
	} else {
		if p.kids == nil {
			p.kids = map[string]*Partial{}
		}
		p.kids[path] = k
	}
	p.mu.Unlock()
	return context.WithValue(ctx, partialKey{}, k), func(d Digests, err error) {
		if err == nil {
			k.finish(d)
		} else if k != nil {
			p.mu.Lock()
			if p.kids[path] == k {
				delete(p.kids, path)
			}
			p.mu.Unlock()
		}
	}
}

func (p *Partial) sized(n int64) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.d.Size = n
	p.mu.Unlock()
}

func (p *Partial) finish(d Digests) {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.d, p.done, p.kids = d, true, nil
	p.mu.Unlock()
}

// forget drops p's members: the analyzer that found them rejected it.
func (p *Partial) forget() {
	if p == nil {
		return
	}
	p.mu.Lock()
	p.kids = nil
	p.mu.Unlock()
}
