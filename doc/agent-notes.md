# Agent notes

What earlier agents learned that neither the rules nor the documents state.

- `Cost.check` is the one judge of an Argon2 cost. `Cost.Validate` and
  `checkScramCost` hand it their two sentinels each: a new entry point calls
  one of the two and compares nothing itself.
- The `DefaultArgon*` constants are wire values, not tunables. vif and logwisp
  derive, bound and store credentials by them; `DefaultArgonSaltLen` is also
  the least SCRAM salt, `DefaultArgonKeyLen` the key both sides derive, and
  `MaxVerifyArgonWork` four times the default product. Moving one breaks
  credentials already deployed.
- logwisp and vif match sentinels with `errors.Is`, and their tests match
  error text by substring. A text may grow by a `: detail`; what it starts
  with stays. logwisp's suite reads `unknown key "<name>"` in the refusal of a
  stray credential key.
- vif passes a nil key in `signed.Verifier.Keys` for a term it does not hold,
  and builds a keyless `Verifier` for `NewSpent` alone. So `Open` passes over a
  key of another size and `NewSpent` checks nothing: `Validate` is the one
  place either is reported.
- A server option sets `serverLimits`, read before a server exists, never the
  server: a refused one builds and starts nothing.
  The server `NewScramServer` returns for it has no maps, no order and no
  goroutine: a new `ScramServer` method that writes to a map or walks the order
  reads `refused` under the lock first. Reading a map needs none: nil is empty.
- `limit`'s tests step its time with `testing/synctest`: the package reads
  `time.Now` and has no clock to set. A `ScramServer` in such a bubble is stopped
  before it ends, or its sweep's goroutine fails the test.
- `limit`'s first client of a /48, and its rate of none, need no guard: a share
  not made yet is always let in, and a refill of zero owes nothing. Each was
  written once, and its removal passed every test.
- A guard's removal is tried on a copy of the module, never in the checkout.
  One whose removal passes the suite is an untested guard, or a redundant one
  to delete.
- `internal/argon2` is where Argon2id runs; the tests import `x/crypto`'s to
  check it. A record's or a credential's bytes depend on every line of it:
  `FuzzIDKey` for a minute is the gate of a change there. `-tags purego` runs
  the Go kernel alone, `-gcflags=-l` alone holds the `clear(in)` of `key`, and
  no test holds the yield in `compute`.
- A `KDF` holds idle memory weakly, so a test that looks at `idle` turns
  collection off (`debug.SetGCPercent(-1)`), or one between two lines takes it.
  The length of `idle` is safe to read: it counts the memories left, collected
  or not.
- `apart` in `internal/argon2` is why no copy of H0 or the key outlives a run,
  but for the two its comment names. A `clear` in its place misses the copies
  the compiler makes: an inlined `blake2b.Sum512` keeps its result in the
  caller's frame.
- What a run leaves at 64 MiB does not show at the few KiB a test takes: making
  the memory sets a collection off, which moves stacks and sends signals, and a
  signal saves the registers. Look for any eight bytes of a digest in a process
  that derived before, collected twice and derived again: before the registers
  were seen to, two such processes in five held one.
- js/wasm has one thread and preempts nothing: without the yield in `compute`, a
  derivation of one lane stops the program's other goroutines until it is done.
  The page's own events wait for it either way, as they did in v0.8.0.
- A benchmark that reads one token over and over trains the branch predictor on
  it: a scan of 340 ns showed as 90. Read many in turn.
- A `KeyCache` gives its keys up to the exchange that takes them and has them
  back at the server's proof, so between a challenge and its final it holds
  none for that server, and a second client there meanwhile derives. A test
  reads `kept` after an exchange ended, never in the middle of one.
