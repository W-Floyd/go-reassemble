package builtin

import reassemble "github.com/W-Floyd/go-reassemble"

// Rebases are the version resets every store must have had: when an op's or analyzer's
// ID is numbered back down, list it here, so a store opened by this code renames the old
// version's records to the new number. Remove an entry once no store still needs it.
var Rebases = []reassemble.Rebase{}
