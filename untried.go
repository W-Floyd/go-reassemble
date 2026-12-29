package reassemble

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// News counts the changes to a store, by anyone, that may give work to what had none left. A
// count that has not moved says there have been none; one that has, that there may be some.
type News struct {
	// Rescan counts what Rescan may have something to do with: objects stored, but for data
	// nothing is to try (TriedRaw), recipes changed, but for those of storage only
	// (Recipe.StorageOnly), refs set and paths added.
	Rescan int64
	// Tidy counts what Prove, Pack and GC may: as Rescan, and refs deleted, but no recipe that
	// GC deletes with its object.
	Tidy int64
}

// NewsCounter is a Store that counts News, across restarts.
type NewsCounter interface {
	// News is of what is committed; errors.ErrUnsupported if this store has no counts after all.
	News() (News, error)
}

func (a *Archive) news() (n News, ok bool, err error) {
	nc, ok := a.root.(NewsCounter)
	if !ok {
		return n, false, nil
	}
	n, err = nc.News()
	if errors.Is(err, errors.ErrUnsupported) {
		return n, false, nil
	}
	return n, err == nil, err
}

// settledNote is the store note of the News.Rescan at which a Rescan by the analyzers named, by
// hash, was seen to leave nothing to do: "HASH NEWS", and if it passed over objects that do not
// build, the store's generation too, any change of which may have one build.
const settledNote = "reassemble.settled"

func (a *Archive) settledMark(ans analyzers, n News) string {
	keys := []string{ans.hash()}
	for _, op := range a.reg.Ops() { // joining needs splice, and what does not build may one it lacked
		keys = append(keys, op.ID().String())
	}
	slices.Sort(keys)
	return fmt.Sprintf("%s %d", consultedHash(keys), n.Rescan)
}

func lostMark(mark string, gen Generation) string { return fmt.Sprintf("%s %d", mark, gen[0]) }

// Untried reports whether a Rescan, by this archive's analyzers and at its effort, may find
// anything to do: RescanOwed, and also objects stored since that no analyzer was offered. It is
// a few reads of small rows, whatever the store's size, and as good after a restart.
//
// No is certain, but that a file of the store's put back by hand is not seen. Yes may be wrong:
// until the next Rescan, after an ingest at full effort, a Redo, or a GC that swept containers.
// It is always yes of a Store that is no NewsCounter, and with a KindFingerprinter that is not
// FingerprintedKinds. Objects a Rescan passed over as they do not build are not something to do
// until the store's blobs or recipes change.
func (a *Archive) Untried() (bool, error) {
	noted, err := a.root.Note(settledNote) // before the news, which only grows
	if err != nil || len(noted) == 0 {
		return true, err
	}
	n, ok, err := a.news()
	if err != nil || !ok || !slices.ContainsFunc(noted, func(v string) bool {
		f := strings.Fields(v)
		return len(f) > 1 && f[1] == fmt.Sprint(n.Rescan)
	}) {
		return true, err
	}
	ans := a.analyzers()
	if ans.unlisted() {
		return true, nil
	}
	mark := a.settledMark(ans, n)
	if slices.Contains(noted, mark) {
		return false, nil
	}
	gen, ok := a.committed()
	return !ok || !slices.Contains(noted, lostMark(mark, gen)), nil
}

// unlisted reports whether some analyzer's results depend on kinds it does not list.
func (ans analyzers) unlisted() bool {
	return slices.ContainsFunc(ans.list, func(an Analyzer) bool {
		_, by := an.(KindFingerprinter)
		_, lists := an.(FingerprintedKinds)
		return by && !lists
	})
}

// noteSettled records that at n a Rescan by ans has nothing to do, but if lost for objects that
// did not build at gen.
func (a *Archive) noteSettled(ans analyzers, n News, lost bool, gen Generation, genOK bool) error {
	if ans.unlisted() || lost && !genOK {
		return nil
	}
	mark := a.settledMark(ans, n)
	if lost {
		mark = lostMark(mark, gen)
	}
	return a.replaceNote(settledNote, mark, func(string) bool { return true })
}

// replaceNote makes v the only value under ns of those that old picks.
func (a *Archive) replaceNote(ns, v string, old func(string) bool) error {
	noted, err := a.root.Note(ns)
	if err != nil {
		return err
	}
	if !slices.Contains(noted, v) {
		if err := a.root.AddNote(ns, []string{v}); err != nil {
			return err
		}
	}
	for _, o := range noted {
		if o != v && old(o) {
			if err := a.root.DeleteNote(ns, o); err != nil {
				return err
			}
		}
	}
	return nil
}

// left is what a Rescan could not do, and need not try again until something changes.
type left struct {
	lost  []Hash          // passed over: they do not build
	parts map[string]bool // keys of sets of parts not joined for want of one
	// members is whether files whose members it did not join may be passed over too, as it is
	// if nothing changed after it tried them: the news then.
	members bool
	news    News
}

// settleRescan plans a Rescan again and, if there is nothing to do but what is in l, notes that. What
// was stored since the last plan, by that rescan or beside it, is planned for like the rest.
func (a *Archive) settleRescan(ctx context.Context, ans analyzers, l left) error {
	n, ok, err := a.news()
	if err != nil || !ok {
		return err
	}
	gen, genOK := a.committed()
	p, err := a.planRescan(ctx, ans)
	if err != nil || p.relisted > 0 {
		return err
	}
	var open []Hash
	for _, b := range p.blobs {
		open = append(open, b.h)
	}
	for _, j := range p.jobs {
		open = append(open, j.h)
	}
	for _, h := range open {
		if !slices.Contains(l.lost, h) {
			return nil
		}
		if ok, err := a.buildsNow(ctx, h); err != nil || ok {
			return err
		}
	}
	if len(p.members) > 0 && !(l.members && l.news.Rescan == n.Rescan) {
		return nil
	}
	sets, err := a.joinSets(ctx, ans)
	if err != nil || slices.ContainsFunc(sets, func(j joinSet) bool { return !l.parts[j.key] }) {
		return err
	}
	lost := len(l.lost)+len(l.parts) > 0
	if !lost {
		a.settled.set(gen, genOK, n, ans, p.kinds, RescanReport{Skipped: p.skipped + p.jobsSkipped}, false)
	}
	return a.noteSettled(ans, n, lost, gen, genOK)
}
