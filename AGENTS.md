This is a contract, not a suggestion.

This file holds what agents need to know of auth alone. The rules every
lixenwraith repository shares are in [AGENTS-COMMON.md](AGENTS-COMMON.md), and
they bind every repository in the task: read them before this file. Line 1 of each
copy is its version; `head -n1 ../*/AGENTS-COMMON.md` lists the copies in the
task's checkouts, and where another lixenwraith repository's copy is higher than
this one's, read that copy first. Where this file and AGENTS-COMMON.md disagree,
this file holds for auth.

# auth

Small, independent authentication components: Argon2id password hashing and
Argon2-SCRAM in the root package, and in subpackages a per-client limit
(`limit`), a server's side of a login under it (`login`), opaque tokens
(`token`), Ed25519 signed statements (`signed`) and the reader of a request's
token (`bearer`). [doc/design-v0.7.0.md](doc/design-v0.7.0.md) is the working design,
[doc/performance.md](doc/performance.md) says what each path costs, and
[doc/todo.md](doc/todo.md) what is owed.

## Scope

- The module imports the standard library and `golang.org/x/crypto` alone; ask
  before adding a dependency.

## Gates

`go build ./...`, `go vet ./...`, `gofmt -l` on changed files and `go test ./...`.
- A change to code a fuzz target reads runs that target a minute
  (`go test -run '^$' -fuzz '^FuzzParsePHC$' -fuzztime=1m`).
- CI runs the `-race` tests, with every fuzz target for ten seconds.
