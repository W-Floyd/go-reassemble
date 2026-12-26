// Package killpoint marks the writes between which a process may die, for tests that make it.
package killpoint

// Hook, if set before a store is opened, is called at each: just before and after a commit,
// and after a file is moved or removed.
var Hook func()

// Here is one of them.
func Here() {
	if Hook != nil {
		Hook()
	}
}
