package reassemble

// RefFSOpens is how many ranges reads through f have opened.
func RefFSOpens(f *RefFS) int64 { return f.opens.Load() }
