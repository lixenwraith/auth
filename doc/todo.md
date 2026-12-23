# To Do

Planned work, in order. Each item names what to build, how it fits the seams
in place, and how to verify it. Finished items leave this list for the
[design](design-v0.7.0.md), which holds the API and the reasons of both.

1. **`limit`, the per-client limiter** (v0.10.0). logwisp's `netacl.Table`
   moved here as `auth/limit`: a burst refilled at a rate, slots held while an
   attempt is unfinished, a table that fails closed, a /48 held to a sixteenth
   of it; with it `Wait`, a key for a name (`Name`) beside one for an address
   (`Addr`), and a table size. Verify with logwisp's three limiter tests moved
   with the code, a test for each addition, and every guard's removal failing
   a test; then logwisp's `netacl` and identity's `budget.go` take it under
   their own suites.
2. **`login`, the server's side of the exchange** (v0.11.0). `auth/login`:
   `Server.Begin` and `Finish` over a `ScramServer` and a `limit.Table`, an
   attempt a hello, a slot held until the proof, a stray proof charged as a
   hello is, one refusal for every failed proof, the refund left to the
   caller. It imports no `net/http`. Verify with tests of its own for each of
   those rules, then with logwisp's `begin` and `finish` and identity's
   `login` calling it under their own suites.
3. **A credential's bytes from a TOML table.** `Credential`'s `Salt`,
   `StoredKey` and `ServerKey` carry `toml:"-"`, since config reads a `[]byte`
   as a list of numbers: a credentials file goes through `Export` and
   `ImportCredential`. Once config decodes base64 text into a byte field, tag
   the three with `Export`'s names, and verify by decoding a table `Export`
   wrote into the struct.
4. **`runtime/secret` around `apart`.** `apart` in `internal/argon2` misses a
   stack a collection moves and registers a signal saves while H0 or the key
   passes there. `secret.Do` reaches both, on Linux: elsewhere it is a plain
   call, so `apart` stays inside it. Take it once it is in a build without
   `GOEXPERIMENT`, and verify by a search of the process at `GOGC=1`.
