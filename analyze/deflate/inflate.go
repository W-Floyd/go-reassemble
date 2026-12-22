package deflate

import rgz "github.com/W-Floyd/go-rapidgzip"

// DefaultInflateAhead is SetInflateAhead's default.
const DefaultInflateAhead = 1 << 30

// inflateBudget bounds the plain text go-rapidgzip decodes ahead of its readers, for every
// Reader in the process: each alone reads ahead twice its workers' chunks, and 40 analyses
// at once held 11 GB. rankflate's Readers take it as the default.
var inflateBudget = rgz.NewBudget(DefaultInflateAhead)

func init() { rgz.SetDefaultBudget(inflateBudget) }

// SetInflateAhead sets the plain text all of the process's inflates may decode ahead of
// their readers, together; past it each decodes in turn.
func SetInflateAhead(n int64) { inflateBudget.SetLimit(n) }
