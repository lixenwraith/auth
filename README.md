# auth

Small, independent authentication components for Go 1.27+: Argon2id password
hashing and Argon2-SCRAM in the root package, and in subpackages a limit on what
each client attempts (`limit`), a server's side of a login under it (`login`),
opaque tokens (`token`), Ed25519 signed statements (`signed`) and the reader of a
request's token (`bearer`). The module imports the standard library and
`golang.org/x/crypto` alone, and `bearer` alone imports `net/http`.

## Argon2-SCRAM

This is a **package-specific JSON challenge/response protocol using Argon2id and
HMAC-SHA256**, not standard SASL SCRAM-SHA-256. Both peers must implement this
protocol. It does not implement SASLprep. Use authenticated TLS (HTTPS/WSS for
HTTP/WebSocket transports), including server certificate and hostname
verification. SCRAM does not encrypt subsequent application traffic.

Provision directly; do not create a PHC hash just to convert it:

```go
cred, err := auth.NewCredential(username, password)
if err != nil {
    return err
}
// Persist cred.Export() in protected storage, then load with ImportCredential.
if err := server.AddCredential(cred); err != nil {
    return err
}
```

For a service, construct `server` using
`NewScramServerWithDecoyKey(decoyKey)` and handle its error. Provision and persist
at least `MinDecoyKeyLen` (32) random bytes for this key, separately from
credentials. Reuse it across restarts and all replicas sharing the credential
database. `NewScramServer()` remains available for single-instance use, but its
random key changes unknown-user salts on every restart, which can reveal account
existence to repeated probes. Always call `server.Stop()` at shutdown.

Both constructors take options for one server's limits:
`WithHandshakeLimit(n)`, 1 to 1,048,576 handshakes in flight in place of 4096,
and `WithHandshakeTimeout(d)`, over zero and an hour at most in place of 30
seconds; a client's own exchange keeps 30. `WithProfile(cost)` holds every
credential to that cost and a 16-byte salt, and shows it to unknown names from the
first hello on: a server that may start without a user wants it, or an unknown name
is shown the default cost until the first one is added. A value out of range is
`ErrSCRAMServerOption`: `NewScramServerWithDecoyKey` returns it, and the server
`NewScramServer` returns answers every step with it.

The exchange is:

1. Client: `NewScramClient(username, password)` then `StartAuthentication()`.
2. Server: `ProcessClientFirstMessage(first.Username, first.ClientNonce)`.
3. Client: `ProcessServerFirstMessage(challenge)`.
4. Server: `ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof)`.
5. Client: `VerifyServerFinalMessage(final)` before accepting login or any token
   delivered with it.

A server open to a network runs steps 2 and 4 through
[`login`](#a-login-under-a-limit), which bounds what each client may try.

### The client's bounds

A client holds a challenge to a band before any derivation. Choose it locally;
never copy it from a challenge.

- The floor is 3 iterations and 64 MiB by default, so a hostile server gets no
  cheaply guessable password proof. `WithMinArgonCost(iterations, memoryKiB)`
  sets another for a trusted deployment.
- The ceiling is twice the floor, in iterations and in memory, so a hostile
  server spends no more than that on a login it is shown.
  `WithMaxArgonCost(iterations, memoryKiB)` sets another; the package's
  execution limits bound it either way.
- `WithMaxArgonThreads(lanes)` bounds the lanes, 16 by default. Lanes change no
  work; it is for a host that runs fewer.

A challenge under the floor is `ErrSCRAMParamsTooSmall`, one over the ceiling
or the package's limits `ErrSCRAMParamsTooLarge`, each saying what was asked and
the bound it met. Invalid configuration, a ceiling under the floor included, is
rejected by `StartAuthentication`.

Before v0.8.0 the default ceiling was the package's limits, 16 iterations and
256 MiB: a client of a server above twice its floor now needs `WithMaxArgonCost`.

### Keys kept between logins

`WithKeyCache(cache)`, of a `NewKeyCache(n)`, has a client log in again to a
server it proved its password to without deriving: the cache keeps the two keys
the password derived at that server's salt and cost, as RFC 5802 lets a client,
for at most `n` servers, the one longest unused giving way.

- The challenge is held to the client's band first, as without a cache, and the
  server still proves itself: its signature is checked under the kept key.
- Keys are kept once `VerifyServerFinalMessage` accepted the server, and are
  tried once: an exchange that took them and did not end so leaves none, and the
  next derives. Another salt, cost or name is another server to the cache.
- A cache is one password's and stands for it: kept keys log in where they were
  kept whatever password a client holds, though at no other salt. Make one a
  password, give it to no other user's client, and `Clear` it when the password
  changes or its user leaves. It lives in memory alone, and what it gives up is
  zeroed.

### A credential's form

A credential has one form, `Export`'s: the keys `username`, `salt`,
`argon_time`, `argon_memory`, `argon_threads`, `stored_key` and `server_key`,
the three byte fields as padded base64.

- `encoding/json` writes the struct in that form and reads it by its own
  rules: a key in any case, a stray key passed over, base64 with a line break
  in it taken. A struct decoded so is not a checked one: call `Validate`.
- `ImportCredential(map)` is the strict reader, of the map a TOML or a JSON
  decoder made: it validates, and refuses by name a key `Export` does not
  write (`ErrCredUnknownKey`). A number may be of any integer kind, an
  integral float or a `json.Number`; one its field cannot hold is
  `ErrCredOutOfRange`.
- `CredentialText` is that form as a struct of text and whole numbers, under the
  same `toml` and `json` keys: a field for a TOML decoder, `lixenwraith/config`
  or a strict `json.Decoder` to fill, whose `Credential()` checks it by
  `ImportCredential`'s rules. A stray key is the decoder's to refuse.
- `Credential`'s own `toml` tags name the four scalars alone, as a TOML decoder
  reads a byte field as a list of numbers.

`ValidateUsername(name)` and `a.SameProfile(b)` are the server's own checks of
a name and of two credentials' shared profile, for a loader to run before a
server exists.

### Channel binding

Pass `WithChannelBinding(data)` to both `ProcessServerFirstMessage` (client) and
`ProcessClientFinalMessage` (server) to commit the proof to the transport. Both
peers must derive identical bytes, e.g. SHA-256 of the server's leaf certificate
DER (RFC 5929 style, stable across pooled connections) or an RFC 9266 TLS
exporter (per connection). A relay that terminates TLS with any other
certificate, even one your CA trusts, then fails the proof, so it can neither
complete the login nor obtain a token issued with it. Bound and unbound peers
never agree, so there is no silent downgrade; an empty or oversized (>64 bytes)
binding returns `ErrSCRAMChannelBinding`. A mismatch is reported as
`ErrInvalidCredentials`, like a wrong password. When later requests travel on
new connections (HTTP), the client must also pin the bound certificate on them.
Nil options are ignored; a repeated `WithChannelBinding` keeps the last one.

v0.5.0 added the variadic `...ExchangeOption` parameter to both methods. Calls
compile unchanged; interfaces or method values declaring the old signatures must
be updated.

Check every error and abort the exchange on failure. Only a successful **server
final** authenticates a user; use its `Username`, never a separate identity from
an untrusted request. Bind the exchange to its connection/request context in the
application. See [example_test.go](example_test.go) for a complete exchange.

`ScramServer` is safe for concurrent use. Each `ScramClient` belongs to one
exchange and must not be shared concurrently. Starting again discards previous
state. Challenges and final messages are single-use; errors consume client state.
`Reset` clears transient keys while retaining the public username/password fields
for retry. Secret clearing is best effort; Go strings and runtime copies cannot
be reliably erased.

All credentials in a server must share Argon2 parameters and salt length:
`WithProfile`, or else the first one added, sets that profile for the server's
life, and `AddCredential` returns `ErrSCRAMCredentialProfile` for another. Load
the full credential set before accepting traffic and use identical profiles on
replicas.
Unknown users receive stable decoy challenges and fail at the proof step with
`ErrInvalidCredentials`, as wrong passwords do. This reduces enumeration signals;
it is not a guarantee against statistical timing analysis. Application responses,
registration, logging, and rate limits must not disclose account existence.

`AddCredential` validates and copies its input; check the returned error.
Replacement and `RemoveCredential(username)` invalidate pending handshakes for
that user. They do not revoke tokens or application sessions already issued.
Adding a credential the server has already changes nothing, so a service whose
store another process changes adds what the store holds at every step
([`login`](#a-login-under-a-limit)'s `Refresh`).
`Abandon(fullNonce)` frees one handshake whose client went away after the
challenge, so a dropped connection does not hold its slot for the handshake
timeout; call it instead of running the proof step with an empty proof. `Stop`
discards pending handshakes and rejects further authentication.

## A limit on each client

`limit` bounds what one client may attempt: a burst refilled at a rate, and how
many attempts it leaves unfinished.

```go
table := limit.New(limit.Limits{Burst: 10, Rate: 10.0 / 60}) // 10, then 10 a minute
client := limit.Addr(addr)                                   // a netip.Addr
if !table.Take(client) {
    retryAfter := table.Wait(client)
    // refuse
}
```

- `limit.Addr(addr)` is the client at an address. An IPv6 one counts by its /64,
  which one host usually holds whole, link-local per zone; an IPv4 address mapped
  into IPv6 or carried by NAT64 is the IPv4 client. The address is the caller's to
  establish: behind a proxy it is the one the proxy names, believed from the proxy
  alone, or every player shares one budget.
- `limit.Name(name)` is a client by name, an account that has proved itself. Never
  key a login by the name it claims: anyone could lock a name out.
- `Limits` are `Burst` and `Rate` (attempts at once, and a second), `Slots`
  (unfinished at once), `Pool` (what the slots stand for in all, such as a server's
  4096 handshakes) and `Keys` (clients tracked at once, 65,536 unless set). An IPv6
  /48, 65,536 /64s that are free to whoever holds it, takes a sixteenth of the keys
  and of the pool at most.
- A table full of clients refuses new ones: it fails closed. One it tracks is never
  refused for want of room, and one that owes nothing makes room, a whole refill
  after it came to rest at the latest.
- `Take` spends an attempt, and with `Slots` takes a slot, which `Release` frees or
  `Hold(client, id, life)` keeps under an id until `Done` or its time is up.
  `Wait` is how long until `Take` would admit the client. `Refund` returns an
  attempt that did not count.
- `Limits.Validate()` reports limits that would not limit as written: call it on
  limits an operator sets. A table made of such admits nobody.

A call costs the same however many clients are tracked, some 230 bytes each, but
for those it forgets: the first after a flood pays for all of that flood.

## A login under a limit

`login` runs a server's two steps of the exchange for whichever transport carries
them. It imports no `net/http`.

```go
logins := login.Server{
    Scram: func() *auth.ScramServer { return scram },
    Limit: limit.New(limit.Limits{Burst: 10, Rate: 10.0 / 60, Slots: 10,
        Pool: auth.ScramMaxHandshakes}),
}
challenge, err := logins.Begin(client, hello) // auth.ClientFirstRequest
final, err := logins.Finish(client, proof)    // auth.ClientFinalRequest
```

- A hello costs an attempt and holds a slot until its proof, or for the server's
  handshake timeout. A proof for no exchange its client holds, a stray one or one
  that comes too late or from another address, costs an attempt as well.
- **Answer a client by the sentinel, never with the error's text:** `ErrThrottled`
  (HTTP's 429, with `Limit.Wait` as its `Retry-After`), `ErrBusy` (503),
  `ErrMalformed` (400) and `ErrFailed` (401). Every refused proof is one
  `ErrFailed`; the error's text is its cause, which tells a wrong password from an
  expired exchange, for the log.
- A success stays charged until `Refund(client)`. Refund it only where what it made
  is bounded for its subject, as `token.NewTable`'s share does, or one valid
  password makes sessions without end.
- `Abandon(client, fullNonce)` ends an exchange whose connection closed before its
  proof.
- `Refresh`, a field of its own, is for credentials that change while the server
  runs, in a store an operator writes to. It runs in both steps, once the attempt is
  charged, and has the server hold the user's credential as the store does now, with
  `AddCredential` or `RemoveCredential`; its error is `ErrBusy`. A proof is checked
  after it: one that succeeds was made with the credential `Refresh` saw, so a reset
  password never outlives its reset. Whatever a success then writes is still the
  store's to hold to that credential, in the statement that writes it. Give the
  lookup a context the client cannot cancel: one that hangs up in the middle
  spends a database connection otherwise.
- The client's address, a channel binding (an option of `Finish`), a bound and a
  deadline on every body, what a success is given and the wire's form stay the
  caller's.

## Password hashing and migration

`HashPassword(password, opts...)` returns an Argon2id PHC record.
`VerifyPassword(password, phc)` verifies it. New passwords must contain
`MinPasswordLen` to `MaxPasswordLen` (8–1024) **bytes**; applications should
apply their own password policy. Verification and explicit `DeriveCredential`
allow older shorter passwords. Defaults are 64 MiB, 3 iterations, 4 lanes, a
random 16-byte salt, and a 32-byte digest. Do not use the low-cost test
parameters in production.

`Cost{Time, Memory, Threads}` is a cost as a settings file carries it:
iterations, KiB and lanes, under the `toml` and `json` keys `time`, `memory` and
`threads`.

- `DefaultCost()` is the default above. `cred.Cost()` reads a credential's and
  `PHCCost(phc)` a PHC record's, without running it.
- `cost.Validate()` reports a cost no KDF entry point runs, naming the field
  and its limit. Every entry point applies the same check before allocation.
- `cost.AtLeast(floor)` compares iterations and memory; lanes change no work.
  No floor is enforced where a credential is made or loaded: a loader that
  wants one, or the band its dialers accept, asks `AtLeast`.
- `WithCost(cost)` configures `HashPassword` or `NewCredential` with all three,
  a zero field an error. `WithTime`, `WithMemory` (KiB) and `WithThreads` set
  one each and keep the default on zero: a cost read from a file wants
  `WithCost`.

Existing short PHC salts of 8–15 bytes remain verifiable but cannot be migrated
to SCRAM; reset/re-enroll those credentials with fresh salts.

`MigrateFromPHC(username, password, phc)` verifies the password and derives a
SCRAM credential, normally reusing the single KDF result. A non-32-byte PHC
digest requires a second derivation. After migration, remove the old PHC record:
its digest is the salted password from which both SCRAM keys can be derived, so
a record kept logs in over SCRAM without the password. Where another
authentication path still needs the record, call `VerifyPassword` and then
`NewCredential` instead, or `DeriveCredential` under a fresh random salt for a
password shorter than `MinPasswordLen`: one more derivation.

`ValidatePHCHashFormat` checks syntax, encoding, and structural parameter limits
without running the KDF. A syntactically valid record may still exceed execution
limits: `PHCCost` and `Validate` tell. PHC and SCRAM base64 fields must be
canonical, with no CR/LF.

### A derivation's memory

A derivation fills 64 MiB at the default cost. Under SCRAM the client fills them
and the server none: a service with many users is better off with it than with
checking passwords itself.

Where a process derives, it uses the memory again from one derivation to the
next, so it holds 64 MiB for each one that ran at once since the last garbage
collection, which takes back what is idle. A derivation leaves its memory wiped.

The functions set no bound on how many run at once, and a hundred logins
arriving together would fill 6 GiB. A server puts one of its own around them, with
a timeout for who waits, or derives on a `KDF`:

```go
kdf := auth.NewKDF(4) // four at once, in 256 MiB, however many wait
err := kdf.VerifyPassword(password, phc)
```

- A `KDF` has `HashPassword`, `VerifyPassword`, `MigrateFromPHC`,
  `NewCredential` and `DeriveCredential`, each the function of its name. It is
  safe for concurrent use, so a process holds one; a caller past its bound waits,
  for as long as it takes.
- `WithKDF(kdf)` has it run a `ScramClient`'s derivation, for a process of many
  clients. The wait counts against the exchange's 30 seconds.
- Each cost uses memory of its own size again. While records of two costs are
  checked, both costs' memory can be held until a collection.
- Memory in use is live heap, and the default `GOGC` lets garbage grow to match
  it: where that is too much, set `GOMEMLIMIT`.

[doc/performance.md](doc/performance.md) says what each path costs.

## Opaque tokens

`token` makes and checks opaque bearer tokens: 32 bytes of `crypto/rand` as 43
characters of unpadded base64url, kept only as their SHA-256.

- `token.New()` returns a token and the hash a store keeps of it.
- `token.Hash(shown)` is what a store looks a presented token up by. A string
  of any other shape is refused unhashed (`token.Valid`): a cookie may be as
  long as the request header. A token is never decoded, so no second spelling
  of it matches.
- `token.NewTable(life, max, share)` holds tokens in memory, each naming its
  subject for `life` on the monotonic clock: `Issue`, `Subject`, `End`,
  `EndSubject`. A full table, or a subject at its share of it, refuses a new
  token rather than end a live one; an unknown, misshapen, ended or expired
  token names nobody, alike. One life makes issue order expiry order, so
  nothing is swept: `Subject` and `End` are O(1), `Issue` is too once it has
  dropped the expired tokens at the front of the order, and `EndSubject` walks
  the order until it has found the subject's tokens.

A store that persists tokens keeps `Hash`'s result and applies the same rules
in its own statements, where alone they can hold:

- Look a token up by its hash in one statement that also asks for life and an
  enabled subject, so unknown, expired, revoked and disabled are one "not
  found".
- Write and read expiry on one clock, the database's.
- Bound a subject's tokens in the transaction that adds one. Only then may a
  successful login refund its attempt, or valid credentials make rows without
  limit.
- Slide a token in the statement that renews it, past half its life, so a use
  costs no write, and give a sliding token a last day.
- Never ask the store about a token `Hash` refused.

A pepper or a slow hash adds nothing at 256 random bits, and a lookup by hash
needs no constant-time comparison: the presenter chooses the preimage only.

### In a request

`bearer` reads auth's opaque tokens only.

- `bearer.Token(r, cookie)` is the token a request presents: the Bearer
  credential, else the cookie named (`""` reads none). A Bearer credential is
  never passed over for the cookie, malformed or not; another scheme, a proxy's
  Basic, leaves the cookie in charge; two `Authorization` headers or two
  cookies of the name are refused. `ErrNoToken` is the anonymous request,
  `ErrBadToken` one to refuse.
- `bearer.Cookie(name, path, value, keep)` is the cookie a page holds a token
  in: `HttpOnly`, `Secure`, `SameSite=Strict`. An empty value clears it, under
  the same name and path. `keep` is how long the page holds it, at least the
  token's life; the store alone decides whether it is still good.
- Routes a cookie authorizes that change state also want the standard
  library's `http.CrossOriginProtection`: `SameSite` lets a sibling host of the
  site through.

`ParseBearerToken(header)`, in the root package, parses the case-insensitive
Bearer scheme and RFC 6750 token alphabet for any other credential, such as a
JWT. It rejects whitespace inside tokens, misplaced padding, and oversized
input. It only extracts a token; always validate it afterward.

## Signed statements

`signed` makes and checks Ed25519 statements read away from their signer. One
algorithm and no negotiation: a token names none, and a verifier holds its
keys.

- `signed.Message(domain, fields...)` is the bytes a signature covers: the
  domain, a zero byte, then each field behind its length, so no statement of
  one domain reads as another's. A domain is a constant of the program, with
  the program's own name in it (`"app ticket"`).
- `signed.Sign` and `signed.Verify` sign and check a message that needs no
  body: a proof of a key over a verifier's fresh nonce.
- `signed.Seal(key, domain, body)` makes a `Token`: the body as marshaled,
  kept byte for byte, and its signature. A body is the caller's own JSON
  struct with a `Window()` in Unix seconds.
- `Verifier{Domain, Keys, Leeway, MaxLife}.Open(token, &body, now)` checks the
  size, then the signature under one of the keys, then decodes strictly (no
  unknown field, one document), then reads the window, `Leeway` either way.
  Without a `MaxLife` it opens nothing. The caller then checks what the body
  says: its audience, its kind, the key it names.
- `Leeway` and `MaxLife` count in whole seconds, a fraction dropped: a
  `MaxLife` under a second opens nothing. `Verifier.Validate()` says so before
  the first token, and reports a negative `Leeway`, an empty domain or one with
  a zero byte, no key or more than four, and a key that is not 32 bytes.
  `Open` and `Verify` refuse such a domain where `Message`, `Sign` and `Seal`
  panic on it, and `Open` passes over a key of another size.
- A token verifies over its body's bytes: carry it as received. One `Seal`
  made survives `json.Marshal` of the token and nothing else: an indenting
  encoder or a decode of its body changes the bytes, as a re-marshal does to a
  body signed elsewhere that `encoding/json` would write otherwise (spaces,
  `<`, `>`, `&`).
- A verifier tries at most four keys. Through a rotation the new key reaches
  every verifier first, then the signer; the old one goes `MaxLife` and
  `Leeway` later.
- `Verifier.NewSpent(max)` is the set that lets a token be spent once:
  `Spend(id, body, now)` holds an id until its token can no longer verify, by
  the latest clock it has seen, and refuses a fresh id when full. Call it
  last, or a refused token is spent. Its clock is the latest `now` any call
  gave it and never runs back: one reading far ahead refuses every token that
  ends before it.

## Resource limits

- Password: 1024 bytes at every KDF entry
- SCRAM username: 1–256 UTF-8 bytes; no control characters, comma, or equals (`ValidateUsername`)
- Client nonce / combined nonce: 256 / 512 printable ASCII bytes; no comma
- SCRAM channel binding: 1–64 bytes
- SCRAM salt / key / proof: 16–64 / 32 / 32 decoded bytes
- PHC record / salt / digest: 256 encoded / 8–64 / 16–64 decoded bytes
- Argon2 execution: memory ≤256 MiB, iterations ≤16, lanes ≤16, memory ≥8×lanes KiB
- SCRAM client band: from 64 MiB and 3 iterations to twice that by default, 16 lanes; trusted local policy can override
- Argon2 combined work: memory×iterations ≤786432 KiB-passes (4×default)
- Pending server handshakes: 4096, with a 30-second timeout, unless a server's options set others; a full table drops its oldest
- Clients a `limit.Table` tracks: 65,536 unless set, a sixteenth of them an IPv6 /48's; a full table refuses a new one
- Bearer credential (`ParseBearerToken`): 16 KiB
- Opaque token: 43 characters, 32 bytes of entropy; a table's bounds are its maker's
- Signed token: a body of 1024 bytes, a signature of 64, 4 keys a verifier

These are per-operation ceilings, not aggregate memory/CPU quotas. Set transport
body/frame limits **before decoding**, use connection/request deadlines, rate
limit by peer (`limit`), and bound concurrent derivations for your available RAM.
The server proof path only hashes/HMACs; registration, migration, password checks,
and SCRAM clients run Argon2. Apply limits to all of those routes. Username and
password normalization is application policy and must be identical at both ends.

## Verification

```sh
go vet ./...
go test -race -count=1 ./...
go test -run '^$' -bench . -benchmem ./...

# Run each target separately; keep worker count bounded for KDF fuzzing.
for target in FuzzParsePHC FuzzVerifyPassword FuzzImportCredential FuzzParseBearerToken FuzzScramServerMessages FuzzScramClientMessages; do
    GOMAXPROCS=2 go test -run '^$' -fuzz "^${target}$" -fuzztime=60s -parallel=2
done
GOMAXPROCS=2 go test -run '^$' -fuzz '^FuzzIDKey$' -fuzztime=60s -parallel=2 ./internal/argon2
for target in FuzzTable FuzzAddr; do
    go test -run '^$' -fuzz "^${target}$" -fuzztime=60s ./limit
done
go test -run '^$' -fuzz '^FuzzValid$' -fuzztime=60s ./token
go test -run '^$' -fuzz '^FuzzToken$' -fuzztime=60s ./bearer
for target in FuzzOpen FuzzMessage FuzzFresh; do
    go test -run '^$' -fuzz "^${target}$" -fuzztime=60s ./signed
done
```

CI runs race tests, vet, and short fuzz campaigns. Fuzz KDF paths use bounded test
costs; deterministic tests cover production limits without allocating at those
limits.
