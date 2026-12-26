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

`VerifyPassword` 32 times at the default cost: what one check waits, its CPU and
the process's peak RSS, medians of three runs.

```
at once                  waits       CPU    peak RSS
 1       v0.8.0          75 ms    238 ms     195 MiB
         the function    35       120         68
         NewKDF(4)       37       126         68
 4       v0.8.0         405       409        453
         the function   216       220        261
         NewKDF(4)      214       217        261
16       v0.8.0       2,877       784      1,607
         the function 1,738       448      1,031
         NewKDF(4)      652       188        261
```

- **The function holds what ran at once since the last collection.** v0.8.0 left
  each 64 MiB as garbage, which arrived faster than it was collected.
- **A burst's memory outlives it.** A check in memory used again makes no
  garbage and sets no collection off, so the runtime's own takes what is idle,
  within two minutes, and the one after returns its pages. `GOMEMLIMIT` bounds
  what stays: 1,030 MiB after 16 at once, 483 under a limit of 512.
- amd64 without AVX2 runs the SSSE3 kernel: 302 to 206 ms of CPU for one at a
  time, in a session of its own.
- Other CPUs run the Go kernel. Against the one `x/crypto` has for them it takes
  14 to 16% fewer instructions a block on arm64, 32-bit ARM and in WebAssembly,
  and 5% fewer on 32-bit x86. On loong64 `x/crypto` has an assembly kernel, auth
  none.

## 3. An Argon2id of auth's own

- **`golang.org/x/crypto/argon2` takes no memory from its caller,** it makes the
  64 MiB on every call. `internal/argon2` is the same algorithm in memory it is
  lent, and `FuzzIDKey` holds it to `x/crypto`'s keys.
- **Three kernels,** AVX2, SSSE3 and Go, one block function in each.
  `TestTheKernelsAgree` holds the first two to the third.
- **What a run leaves is wiped:** its memory, and the stack and the registers
  that the password's hashes and the key pass through. What escapes is a stack
  that a collection moves, or registers that a signal saves, in the moment they
  do. So the password is hashed before the memory is made, which sets a
  collection off. v0.8.0 left the key in every process, and the hash a guess at
  the password is checked against in microseconds.
- What the callers make of the key is as it was: the digest read from a PHC
  record and the salted password in `crypto/hmac` stay on the heap until it is
  used again.
- **Idle memory is held by weak pointers,** so nothing has to be freed: once
  logins stop the next collection takes it, as it takes garbage, and the runtime
  hands its pages back a collection later.

Measured and not built:

- Pinned memory: an idle server keeps it, and `GOGC` lets garbage grow to match.
- A `sync.Pool`: it kept 256 to 320 MiB through a collection that took all of a
  `KDF`'s.
- Memory of its own for each of the `KDF`'s slots: taken in turn by one login at
  a time, each was lost to the collection that making the next one's set off.
- Idle memory of any size that suffices: a cheap derivation then holds what a
  costly one had. 16 at 8 MiB beside one at 64 MiB, 192 MiB in all, peaked at
  613 MiB of RSS, against 199 as built and 381 under v0.8.0.
- Memory outside Go's heap: garbage does not grow to match it, 295 MiB of peak
  RSS against 472 to 555 as built for four at once beside 100 MiB/s of it. But
  `GOMEMLIMIT` does not count it, and mapped afresh for each derivation it cost
  more in page faults than the derivation.
- `x/crypto`'s own functions through `go:linkname`: a consumer's build picks the
  version, and nothing would check that the name still means the same.

## 4. The SCRAM server's steps

Medians of 40 runs, one goroutine unless it says otherwise:

```
                        v0.8.0                 v0.9.0
a hello                 4.1 µs   1,040 B       1.9 µs     264 B
a hello, four at once   5.2                    2.4
a proof                 9.9      2,072         7.7      1,456
a pending handshake     293 B, 501 unknown     285 B, known or not
```

- **The lock is what hellos arriving together wait on,** so the random bytes are
  read before it, and under it the decoy's HMAC keeps its keyed state.
- **An unknown name costs what a known one does,** in memory as in work: every
  one's handshake points at the same empty credential.
- **One function builds the message both proofs sign,** once a step.
- What is left is SHA-256 and the system's random source. `crypto/hmac` keys
  itself twice for a proof, 10 of its 17 allocations: an HMAC of auth's own
  would save them, and is not worth owning.

## 5. Tokens and records

Medians of 40 runs, over hundreds of tokens in turn where one is read:

```
                                    v0.8.0                v0.9.0
token.Valid                           330 ns                29 ns
Table.Subject                         840                  520
a token in a Table of 65,536          209 B                177 B
bearer.Token, the header              810 ns               190 ns
ParseBearerToken, 300 characters    2,410                  360
a PHC record read                   3,050   15 allocs      820   4 allocs
ImportCredential                    1,810    7           1,180   5
signed.Open, four keys              1,467 B              1,035 B
```

- **An alphabet is a table of 256 marks.** Ranges compared in turn are branches,
  and a random token's characters give a CPU nothing to predict them by.
- **`Table` and `ScramServer` link their entries themselves,** in place of a
  `container/list` element beside each.
- `signed.Open` builds its message once for all keys, and takes the time it did:
  that is the signature checks, 270 µs here and the standard library's.

## 6. A limit's calls

`limit` (v0.10.0) against the table it came from, logwisp's `netacl.Table`,
65,536 IPv6 clients in turn; medians of five runs:

```
                                  logwisp's           limit
an address's key                   149 ns, 1 alloc     38 ns, none
a hello, its hold and its proof    770                820
a client tracked                   205 B              224 B
the longest call, a full table     5.5 ms             1.4 ms
```

- **A key is the address itself,** compared as it is: no text is made of it.
- **The longest call** is what hellos arriving together wait on. logwisp's reads
  every client six times a refill; `limit` reads the front of an order.
- **A call pays for the clients it forgets,** so the first after a flood and a quiet
  spell pays for the whole flood: some 15 ms for 65,536, as logwisp's did.
- Most of a login's rest is five map lookups and three readings of the clock.

## 7. A login again

A client that kept its keys (`KeyCache`, v0.11.0) against one that derives: a
whole login, the server's steps with it, on four virtual x86 cores of 2.3 GHz.
Natively at the default cost, medians of three runs of
`BenchmarkScramLoginAgain`; in Chromium 159's WebAssembly at one lane, all a
page runs, medians of three logins, and again with its CPU slowed four times.

```
                           derives     kept keys
native, four lanes          27 ms         5 µs
a page, one lane           320 ms       0.3 ms
a page slowed four times   1.3 s          1 ms
```

- **What is left is the exchange's HMACs,** 42 allocations and 3.5 KiB: no
  memory is filled.
- **A page's events wait for a derivation,** so there kept keys are what a login
  again does not stop the program for.
