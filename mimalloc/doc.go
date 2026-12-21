// Package mimalloc replaces the C library's malloc with mimalloc 3.7.2 in Linux builds,
// for the C, C++ and Rust code linked in (zlib, zstd, hdiffpatch, preflate): the static
// binary's musl malloc took 5.2 ms of a 1 KB stream's preflate analysis on the trial server
// against 0.89 ms with mimalloc, and made a zlib rebuild 7x slower. Go's own allocator is
// untouched. The packages that link C, C++ or Rust import it for its effect, so a host
// linking them has it too.
//
// mimalloc hands freed memory back to the OS only from inside an allocator call, which a cgo
// thread that has gone idle never makes: 16 threads that allocated 1 GiB and freed it, then
// sat idle, kept all of it resident. A goroutine purges every PurgeEvery instead, and the
// resident memory falls to under a tenth within three of them.
//
// The sources are mimalloc-3.7.2.tar.gz's src and include (GitHub's v3.7.2 source archive,
// SHA-256 17dc88504eeb6afd06608fb3ee9ded73e1b482a8a606fbccf195a0fd3200b7eb), less other
// platforms' code, with LICENSE.
package mimalloc
