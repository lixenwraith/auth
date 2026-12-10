# auth

Small, independent authentication components for Go 1.27+: Argon2id password
hashing and Argon2-SCRAM in the root package, and in subpackages opaque tokens
(`token`), Ed25519 signed statements (`signed`) and the reader of a request's
token (`bearer`). The module imports the standard library and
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
at least 32 random bytes for this key, separately from credentials. Reuse it across
restarts and all replicas sharing the credential database. `NewScramServer()`
remains available for single-instance use, but its random key changes unknown-user
salts on every restart, which can reveal account existence to repeated probes.
Always call `server.Stop()` at shutdown.

The exchange is:

1. Client: `NewScramClient(username, password)` then `StartAuthentication()`.
2. Server: `ProcessClientFirstMessage(first.Username, first.ClientNonce)`.
3. Client: `ProcessServerFirstMessage(challenge)`.
4. Server: `ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof)`.
5. Client: `VerifyServerFinalMessage(final)` before accepting login or any token
   delivered with it.

Clients reject costs below 64 MiB and 3 iterations by default, preventing a
hostile server from requesting a cheaply guessable password proof. For a trusted
deployment with a different profile, pass `WithMinArgonCost(iterations, memoryKiB)`
to `NewScramClient`. Choose this policy locally; never copy it from a challenge.
`WithMaxArgonCost(iterations, memoryKiB)` is the ceiling: a challenge past it is
refused before any derivation. It is the package's execution limits by default,
which a hostile server may ask in full of every login it is shown; a phone or a
page wants about twice its floor. Invalid configuration, a ceiling under the
floor included, is rejected by `StartAuthentication`.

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

All credentials in a server must share Argon2 parameters and salt length;
`AddCredential` returns `ErrSCRAMCredentialProfile` otherwise. Load the full
credential set before accepting traffic and use identical profiles on replicas.
Unknown users receive stable decoy challenges and fail at the proof step with
`ErrInvalidCredentials`, as wrong passwords do. This reduces enumeration signals;
it is not a guarantee against statistical timing analysis. Application responses,
registration, logging, and rate limits must not disclose account existence.

`AddCredential` validates and copies its input; check the returned error.
Replacement and `RemoveCredential(username)` invalidate pending handshakes for
that user. They do not revoke tokens or application sessions already issued.
`Abandon(fullNonce)` frees one handshake whose client went away after the
challenge, so a dropped connection does not hold its slot for the handshake
timeout; call it instead of running the proof step with an empty proof. `Stop`
discards pending handshakes and rejects further authentication.

## Password hashing and migration

`HashPassword(password, opts...)` returns an Argon2id PHC record.
`VerifyPassword(password, phc)` verifies it. New passwords must contain 8–1024
**bytes**; applications should apply their own password policy. Verification and
explicit `DeriveCredential` allow older shorter passwords. Defaults are 64 MiB,
3 iterations, 4 lanes, a random 16-byte salt, and a 32-byte digest. Do not use the
low-cost test parameters in production.

`WithTime`, `WithMemory` (KiB), and `WithThreads` configure hashing or
`NewCredential`; zero options retain defaults. All KDF entry points reject
invalid or excessive parameters before allocation. Existing short PHC salts of
8–15 bytes remain verifiable but cannot be migrated to SCRAM; reset/re-enroll
those credentials with fresh salts.

`MigrateFromPHC(username, password, phc)` verifies the password and derives a
SCRAM credential, normally reusing the single KDF result. A non-32-byte PHC
digest requires a second derivation. After migration, remove the old PHC record
unless it is still needed by a separate authentication path: its digest is the
salted password from which both SCRAM keys can be derived.

`ValidatePHCHashFormat` checks syntax, encoding, and structural parameter limits
without running the KDF. A syntactically valid record may still exceed execution
limits. PHC and SCRAM base64 fields must be canonical, with no CR/LF.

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
  token names nobody, alike. Every call is O(1): one life makes issue order
  expiry order, so nothing is swept.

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
- A verifier tries at most four keys. Through a rotation the new key reaches
  every verifier first, then the signer; the old one goes `MaxLife` and
  `Leeway` later.
- `Verifier.NewSpent(max)` is the set that lets a token be spent once:
  `Spend(id, body, now)` holds an id until its token can no longer verify, by
  the latest clock it has seen, and refuses a fresh id when full. Call it
  last, or a refused token is spent.

## Resource limits

- Password: 1024 bytes at every KDF entry
- SCRAM username: 1–256 UTF-8 bytes; no control characters, comma, or equals
- Client nonce / combined nonce: 256 / 512 printable ASCII bytes; no comma
- SCRAM channel binding: 1–64 bytes
- SCRAM salt / key / proof: 16–64 / 32 / 32 decoded bytes
- PHC record / salt / digest: 256 encoded / 8–64 / 16–64 decoded bytes
- Argon2 execution: memory ≤256 MiB, iterations ≤16, lanes ≤16, memory ≥8×lanes KiB
- SCRAM client minimum: 64 MiB and 3 iterations by default; trusted local policy can override
- Argon2 combined work: memory×iterations ≤786432 KiB-passes (4×default)
- Pending server handshakes: 4096, with a 30-second timeout; a full table drops its oldest
- Bearer credential (`ParseBearerToken`): 16 KiB
- Opaque token: 43 characters, 32 bytes of entropy; a table's bounds are its maker's
- Signed token: a body of 1024 bytes, a signature of 64, 4 keys a verifier

These are per-operation ceilings, not aggregate memory/CPU quotas. Set transport
body/frame limits **before decoding**, use connection/request deadlines, rate
limit by peer/account, and bound concurrent KDF calls for your available RAM.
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
go test -run '^$' -fuzz '^FuzzValid$' -fuzztime=60s ./token
go test -run '^$' -fuzz '^FuzzToken$' -fuzztime=60s ./bearer
for target in FuzzOpen FuzzMessage FuzzFresh; do
    go test -run '^$' -fuzz "^${target}$" -fuzztime=60s ./signed
done
```

CI runs race tests, vet, and short fuzz campaigns. Fuzz KDF paths use bounded test
costs; deterministic tests cover production limits without allocating at those
limits.
