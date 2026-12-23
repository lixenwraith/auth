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
- **A server that checks passwords itself** derives once a login. `KDF` is the
  memory it does that in, and how many it holds is how many run at once.

## 2. A password check

`VerifyPassword` 32 times at the default cost, medians of three runs; after is on
one `KDF` a caller, four at most:

```
          v0.8.0                         v0.9.0
at once   wall     CPU      peak RSS     wall    CPU      peak RSS
 1         84 ms   275 ms    195 MiB     50 ms   178 ms   133 MiB
 4         97      384       517         53      210      261
16        185      733     1,607         49      193      261
```

- The functions, which make their memory every time, gain the faster kernel
  alone: 195 ms of CPU for one at a time, and the memory of v0.8.0.
- x86 without AVX2 runs the SSSE3 kernel: 209 ms of CPU for one at a time.
- Other CPUs run the Go kernel, as they ran `x/crypto`'s, and gain the memory.

## 3. An Argon2id of auth's own

- **`golang.org/x/crypto/argon2` takes no memory from its caller.** It makes the
  64 MiB on every call, so passwords arriving together leave garbage faster than
  it is collected: the RSS above. `internal/argon2` is the same algorithm in
  memory it is lent, and `FuzzIDKey` holds it to `x/crypto`'s keys.
- **Three kernels,** AVX2, SSSE3 and Go, one block function in each.
  `TestTheKernelsAgree` holds the first two to the third.
- **What a derivation leaves is wiped,** the memory in it and H0 with it: from
  either a guess at the password is checked in microseconds.
- **A `KDF` holds its memory by a weak pointer** while it is idle. Under load it
  made memory for 4 to 11 derivations in 100, as pinned memory did, and one
  collection takes it back once logins stop.

Measured and not built:

- Memory pinned in the `KDF`: an idle server keeps it, and `GOGC` lets garbage
  grow to match.
- A `sync.Pool`: it kept 288 to 352 MiB through the collection that took all of a
  `KDF`'s, and made more than one a caller.
- Memory outside Go's heap: 293 MiB of peak RSS against 446 at four at once
  among other garbage, but `GOMEMLIMIT` does not count it, and mapped afresh for
  each derivation it cost more in page faults than the derivation.
- `x/crypto`'s own functions through `go:linkname`: a consumer's build picks the
  version, and nothing would check that the name still means the same.

## 4. The SCRAM server's steps

Medians of four runs, one goroutine unless it says otherwise:

```
                        v0.8.0                 v0.9.0
a hello                 2.8 µs   1,040 B       1.6 µs     264 B
a hello, four at once   4.4                    2.0
a proof                 6.7      2,072         5.4      1,456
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

Medians, over 1,024 tokens in turn where a token is read:

```
                                    v0.8.0               v0.9.0
token.Valid                         340 ns               31 ns
Table.Subject                       690                  400
a token in a Table                  209 B                177 B
bearer.Token, the header            360                  136
ParseBearerToken, 300 characters    585                  216
a PHC record read                   3,060   15 allocs    740   4 allocs
ImportCredential                    1,530    6           860   4
signed.Open, four keys              280 µs   1,465 B     280 µs   1,042 B
```

- **An alphabet is a table of 256 marks.** Ranges compared in turn send a random
  token's characters every way, and the CPU guesses half of them wrong.
- **`Table` and `ScramServer` link their entries themselves,** in place of a
  `container/list` element beside each.
- `signed.Open` builds its message once for all keys. The signature checks are
  its cost, and they are the standard library's.
