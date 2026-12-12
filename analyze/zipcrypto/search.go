package zipcrypto

import (
	"context"
	"path"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
)

// DefaultCharset is upper+lower+digit: a package's fixed zip password is rarely anything
// but short and alphanumeric. Widen Search.Charset when it is not.
const DefaultCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"

const numericCharset = "0123456789"

// Search bounds a password search, tried only after the listed passwords and the dates fail.
// It is opt-in: a package's password is not always short, so a Search left nil (the default)
// looks at nothing. The bounds keep the work small; DefaultSearch follows go-unbrick's tuning.
type Search struct {
	NumericMaxLen int    // digits-only search, 1..this; 0 skips it
	Charset       string // general search alphabet; "" skips it
	MaxLen        int    // general search length, 1..this
	MaxDeflateLen int    // caps either length for a deflate member, whose verify inflates; 0 no cap
	MaxSize       int64  // skip the exhaustive search on a member larger than this (compressed); 0 unlimited
}

// DefaultSearch follows the bounds go-unbrick ships: a digits-only pass to 10 (a package
// password has been seen to be a plain run of digits), then alphanumeric to 4. A deflated
// member, whose only check is a full decompress, is held to length 2 and 1 MiB.
var DefaultSearch = &Search{NumericMaxLen: 10, Charset: DefaultCharset, MaxLen: 4, MaxDeflateLen: 2, MaxSize: 1 << 20}

// lens resolves how far the two searches run against a member of method, both held down by
// MaxDeflateLen for a deflated one.
func (b Search) lens(method uint16) (general, numeric int) {
	general, numeric = b.MaxLen, b.NumericMaxLen
	if method == 8 && b.MaxDeflateLen > 0 {
		general = min(general, b.MaxDeflateLen)
		numeric = min(numeric, b.MaxDeflateLen)
	}
	return general, numeric
}

// numericSequences are direct candidates for a run of digits: ascending and descending
// sequences (wrapping through 0-9) from every digit, and single-digit repeats, every
// length 1..maxLen. This reaches "0123456789" at once rather than through a full search to
// length 10. Cheap regardless of maxLen, so these join the CRC-confirmed first pass.
func numericSequences(maxLen int) []string {
	if maxLen <= 0 {
		return nil
	}
	if maxLen > 10 {
		maxLen = 10
	}
	seen := map[string]bool{}
	var out []string
	add := func(b []byte) {
		if s := string(b); !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for start := 0; start < 10; start++ {
		var asc, desc, rep []byte
		for n := 0; n < maxLen; n++ {
			asc = append(asc, '0'+byte((start+n)%10))
			desc = append(desc, '0'+byte((start-n%10+10)%10))
			rep = append(rep, '0'+byte(start))
			add(asc)
			add(desc)
			add(rep)
		}
	}
	return out
}

// nameCandidates are candidates built from names (a member's, its container's, its
// siblings'): every non-empty prefix of each, and of each without its extension, in
// original, upper and lower case. A package password has been seen to be such a truncation.
func nameCandidates(names ...string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, name := range names {
		base := path.Base(strings.TrimSuffix(name, "/"))
		if base == "" || base == "." || base == "/" {
			continue
		}
		for _, s := range []string{base, strings.TrimSuffix(base, path.Ext(base))} {
			for n := 1; n <= len(s); n++ {
				add(s[:n])
				add(strings.ToUpper(s[:n]))
				add(strings.ToLower(s[:n]))
			}
		}
	}
	return out
}

// search tries every password of length 1..maxLen over charset, across the CPUs, returning
// the first that try accepts. try must be safe to call concurrently.
func search(ctx context.Context, charset string, maxLen int, try func(string) bool) (string, bool) {
	if charset == "" || maxLen <= 0 {
		return "", false
	}
	var found atomic.Bool
	var result string
	var mu sync.Mutex
	hit := func(pw string) {
		mu.Lock()
		if !found.Load() {
			result = pw
			found.Store(true)
		}
		mu.Unlock()
	}
	var enumerate func(prefix []byte, remaining int)
	enumerate = func(prefix []byte, remaining int) {
		if found.Load() || ctx.Err() != nil {
			return
		}
		if remaining == 0 {
			if try(string(prefix)) {
				hit(string(prefix))
			}
			return
		}
		buf := append(prefix, 0)
		for i := 0; i < len(charset) && !found.Load(); i++ {
			buf[len(buf)-1] = charset[i]
			enumerate(buf, remaining-1)
		}
	}
	for l := 1; l <= maxLen && !found.Load() && ctx.Err() == nil; l++ {
		jobs := make(chan byte, len(charset))
		for i := 0; i < len(charset); i++ {
			jobs <- charset[i]
		}
		close(jobs)
		var wg sync.WaitGroup
		for w := 0; w < runtime.GOMAXPROCS(0); w++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for first := range jobs {
					if found.Load() {
						return
					}
					enumerate([]byte{first}, l-1)
				}
			}()
		}
		wg.Wait()
	}
	return result, found.Load()
}
