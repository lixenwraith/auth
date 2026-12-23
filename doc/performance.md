# auth: what a login costs

What each path spends and why the code has its shape. Every figure is before,
v0.8.0, against after, v0.9.0, on four virtual x86 cores of 2.8 GHz with AVX2
under Go 1.27.5.

## 1. Where Argon2id runs

A derivation at the default cost fills 64 MiB three times. Nothing else in the
module costs a hundredth of it.

- **Under SCRAM the client derives** and the server only hashes: its two steps
  allocate a few KiB whatever the cost, which
  `TestALoginCostsTheServerNoDerivation` holds. This is the form for a service
  with many users.
- **A server that checks passwords itself** derives once a login. It fills the
  same memory again from one login to the next, and bounds how many it fills at
  once: with a `KDF`, or around the functions.

## 2. A password check

`VerifyPassword` 32 times at the default cost, medians of three runs, after as
the function and on `NewKDF(4)`:

```
          v0.8.0                      the function                NewKDF(4)
at once   wall    CPU      peak RSS   wall    CPU      peak RSS   wall   CPU      peak RSS
 1         87 ms  258 ms    196 MiB    42 ms  146 ms     68 MiB   44 ms  158 ms    68 MiB
 4         95     377       518        49     196       261       48     190      261
16        198     784     1,607       115     456     1,030       45     179      261
```

- The function's memory is what runs at once and no more: v0.8.0 left each
  64 MiB as garbage, which arrived faster than it was collected.
- amd64 without AVX2 runs the SSSE3 kernel: 294 to 181 ms of CPU for one at a
  time, in a session of its own.
- Other CPUs run the Go kernel. Against the one `x/crypto` has for them it takes
  15% fewer instructions a block on arm64 and in WebAssembly, and 5% fewer on
  32-bit x86 and ARM. On loong64 `x/crypto` has an assembly kernel, auth none.

## 3. An Argon2id of auth's own

- **`golang.org/x/crypto/argon2` takes no memory from its caller,** it makes the
  64 MiB on every call. `internal/argon2` is the same algorithm in memory it is
  lent, and `FuzzIDKey` holds it to `x/crypto`'s keys.
- **Three kernels,** AVX2, SSSE3 and Go, one block function in each.
  `TestTheKernelsAgree` holds the first two to the third.
- **What a run leaves is wiped:** its memory always, and with it the stack H0 and
  the key pass through, unless a collection moves that stack in the moment they
  do. `TestARunLeavesNothingOfItsKey` reads a process after a run. The same
  search of v0.8.0 finds the key, the state of the last hash, and eight digests
  a guess at the password is checked by in microseconds.
- **Idle memory is held by weak pointers,** so nothing has to be freed: once
  logins stop the next collection takes it, as it takes garbage, and the runtime
  hands its pages back a collection later.
- **The last used is used first.** Memories taken in turn each wait long enough
  to lose theirs to the collection that making the next one's sets off: four
  shared by one login at a time made memory for every one.

Measured and not built:

- Pinned memory: an idle server keeps it, and `GOGC` lets garbage grow to match.
- A `sync.Pool`: it kept 256 to 320 MiB through a collection that took all of a
  `KDF`'s, and made more than one a caller.
- Memory outside Go's heap: 293 MiB of peak RSS against 446 at four at once
  among other garbage, but `GOMEMLIMIT` does not count it, and mapped afresh for
  each derivation it cost more in page faults than the derivation.
- `x/crypto`'s own functions through `go:linkname`: a consumer's build picks the
  version, and nothing would check that the name still means the same.

## 4. The SCRAM server's steps

Medians of five to seven runs, one goroutine unless it says otherwise:

```
                        v0.8.0                 v0.9.0
a hello                 3.1 µs   1,040 B       1.6 µs     264 B
a hello, four at once   4.6                    2.2
a proof                10.1      2,072         8.2      1,456
a pending handshake     293 B, 501 unknown     285 B, known or not
```

- **The lock is what hellos arriving together wait on,** so the random bytes are
  read before it, and under it the decoy's HMAC keeps its keyed state.
- **An unknown name costs what a known one does,** in memory as in work: every
  one's handshake points at the same empty credential.
- **One function builds the message both proofs sign,** once a step.
- What is left is SHA-256 and the system's random source. `crypto/hmac` keys
  itself anew for a proof in five allocations: an HMAC of auth's own would save
  them, and is not worth owning.

## 5. Tokens and records

Medians of seven runs, over hundreds of tokens in turn where one is read:

```
                                    v0.8.0                v0.9.0
token.Valid                           350 ns              48 ns
Table.Subject                         970                530
a token in a Table                    209 B              177 B
bearer.Token, the header              740 ns             140 ns
ParseBearerToken, 300 characters    2,460                250
a PHC record read                   2,720   15 allocs    760   4 allocs
ImportCredential                    1,620    6           880   4
signed.Open, four keys              1,487 B            1,058 B
```

- **An alphabet is a table of 256 marks.** Ranges compared in turn are branches,
  and a random token's characters give a CPU nothing to predict them by.
- **`Table` and `ScramServer` link their entries themselves,** in place of a
  `container/list` element beside each.
- `signed.Open` builds its message once for all keys, and takes the time it did:
  that is the signature checks, 280 µs here and the standard library's.
