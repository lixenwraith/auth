# auth: one home for tokens

Working design. v0.7.0 landed its first part: `token`, `signed` and `bearer`,
which the [README](../README.md) documents. v0.8.0 went to parameters a
settings file can fill and to hardening, documented there too, and v0.9.0 to
[performance](performance.md). `limit` and `login`, the first two items of
[todo.md](todo.md), build on what follows.

## 1. What v0.7.0 settled

- **Layout.** Root stays passwords and SCRAM and keeps `ParseBearerToken`,
  which chess calls under Fiber, where no `*http.Request` exists. Tokens are
  subpackages: `token` (opaque, checked by their issuer), `signed` (Ed25519,
  checked elsewhere), `bearer` (a request's token and its cookie).
- **One import of `net/http`,** `bearer`'s, held by its test. A page links
  no HTTP stack of its own, so nothing a dialer shares may bring one: what a
  client needs of `login` will be a function over the caller's round trip.
- **Two token forms,** since one cannot serve both needs: an opaque ticket
  would have a verifier ask its issuer on every use, and a signed session
  needs a deny list to end early.
- **No store interface.** A store that persists tokens keeps `token.Hash`'s
  result and applies the README's rules in its own statements, where alone
  they can hold. `Table` is the in-memory store, fixed expiry, refusing when
  full.
- **The consumers' choices of the same round:**
  - identity: 16 sign-ins an account, a new one ending the least recently
    seen inside the transaction that adds it; a sign-in slides 30 days from
    each use and never past 90 days after it was made; the page's cookie
    kept those 90 days; expiry written and read on the database's clock.
  - vif: a dialer's ceiling at twice its floor, as logwisp's has it and, from
    v0.8.0, as a client's default is; its signed form on `signed` with its
    bytes unchanged.
- **Left as they are:** `ScramServer`'s sweep goroutine, which a hello could
  now do the work of; vif's resume token, which its publish ticket replaces.

## 2. What is still written more than once

- **A limiter by client: five.** logwisp `internal/netacl/limit.go`,
  identity `internal/api/budget.go`, vif `internal/network/session.go`
  (`AdmissionLimiter`), llmgate `gate/admit.go`, and Fiber's in chess. Four
  copies of the rule that an IPv6 client is its /64; chess has none, so a
  /64 holds 2^64 budgets there.
- **The JSON SCRAM exchange over HTTP: two servers, three clients.** logwisp
  `internal/authz/scram.go` (`ServeAuth`, `begin`, `finish`, the dialer's
  `Token`) and its `scram.js`; identity `internal/api/api.go` (`login`); vif
  `internal/network/account.go` (`SignIn`).

## 3. `limit` (v0.10.0)

logwisp's table moved, with a wait, a key for a name and a table size.

```go
func Addr(addr netip.Addr) Key // an IPv4 address, an IPv6 /64; NAT64; a zone
func Name(name string) Key     // an account, which no address equals
type Limits struct {
    Burst, Rate float64 // attempts at once, and a second
    Slots, Pool int     // unfinished at once; what a /48 holds a 16th of
    Keys        int     // tracked at once, past which a new key is refused
}
func New(l Limits) *Table
func (t *Table) Take(k Key) bool
func (t *Table) Wait(k Key) time.Duration
func (t *Table) Refund(k Key)
func (t *Table) Hold(k Key, id string, until time.Time)
func (t *Table) Done(k Key, id string) bool
func (t *Table) Release(k Key)
```

- **Keys** follow logwisp's rule, the fullest of the four: an IPv4 address;
  an IPv6 /64, link-local per zone; a NAT64 address as the IPv4 one it
  carries; and a /48 held to a sixteenth of a table's keys and of the pool
  its slots stand for, since its 65,536 /64s are free to whoever holds it.
- **One limiter serves the three,** and was tried on copies of each:
  - logwisp: as today. Its three limiter tests pass on the moved code with
    names alone changed; `netacl/limit.go` becomes aliases, +8 -238.
  - identity: `Burst` 10 and `Rate` 10 a minute, `Retry-After` from `Wait`:
    `budget.go` +12 -81, its handler tests passing. It gains the /48 share
    it lacks: today 4,096 /64s of one /48 fill a budget, and every new
    address then waits a minute.
  - vif: a bucket where it has a fixed window: the same burst and long-run
    rate, a wait to the next attempt in place of the window's end. Its
    design says window, so that is vif's to decide (§7).
- **It also closes:** chess's key (`Addr` as its limiter's key generator) and
  llmgate's map, which has no bound until midnight UTC.
- Nothing is budgeted by the name a login guesses: anyone could lock a name
  out. A name's key is for what a login has proved, an account's joins.

## 4. `login` (v0.11.0)

The server's two steps under that limit, whatever carries them.

```go
type Server struct {
    Scram func() *auth.ScramServer
    Limit *limit.Table
}
func (s *Server) Begin(k limit.Key, first auth.ClientFirstRequest) (
    auth.ServerFirstMessage, error)
func (s *Server) Finish(k limit.Key, proof auth.ClientFinalRequest,
    opts ...auth.ExchangeOption) (auth.ServerFinalMessage, error)
func (s *Server) Refund(k limit.Key)
func (s *Server) Abandon(k limit.Key, fullNonce string)
// ErrThrottled (429), ErrBusy (503), ErrMalformed (400), ErrFailed (401)
```

- **It owns only what the consumers share:** an attempt a hello, a slot held
  until the proof or the handshake's timeout, a stray proof charged as a
  hello is, one refusal for every failed proof with the cause wrapped for
  the log alone.
- **What differs stays the caller's, in sight:** the client's address
  (proxies), the binding (an option), what success issues and where (a
  `token.Table` or a row; the body or `bearer.Cookie`), `expires_in`,
  renewal, the wire's envelope and its error form.
- **The refund is the caller's call:** a success is refunded only where what
  it made is bounded for its subject.
- Tried: logwisp's `begin` and `finish` became calls to it, about +20 -35,
  and its suite passed, the throttling and stray-proof tests among them.
- identity then drops its exchange map and the timer it starts an exchange
  to abandon what the SCRAM server's table already drops, and its proof
  step, which today costs no attempt (500 stray proofs drew 500 answers of
  401), is charged.
- **A shared client waits on one wire.** logwisp wraps the hello in its
  chain hello (`{"logwisp":1,"scram":{…}}`), identity names it
  `client_first`; the proof step and both answers already agree. One wire
  changes logwisp's `/auth` and the `scram.js` sites copy (§7).

## 5. Hardening

How v0.7.0 was held, and what the next two take over:

- **Every guard has the test its removal fails,** and the removal is run:
  each guard is taken out in turn and the tests must name it. v0.7.0's 72
  removals are all caught.
- **A cost bound is pinned by what the code reads, never by a stopwatch.** A
  test that timed the no-scan bound missed its own guard's removal one run
  in three; the tests that replaced it age an entry out of its place and
  assert the front alone is read.
- **A fuzz target for every parser,** and known answers for every wire
  another program already holds: identity's and chess's stored hashes, vif's
  passes, tickets and proofs.

For `limit` and `login`, each threat with what meets it:

- Telling a wrong password from an unknown name: decoy salts, and one
  `ErrFailed` for every refused proof.
- A challenge nobody answers: 30 s, `Abandon`, and a full handshake table
  that drops its oldest without a scan. A hello into 4,096 unanswered
  handshakes cost 64 µs before v0.7.0, and since then what one into none does.
- A flood of attempts from one holder of many addresses: the /64 and the
  /48 share.
- A table grown without bound: `Keys`, failing closed, and a sweep of the
  idle that also gives back a flood's memory.
- A refund that mints: §4's rule. identity showed it: 300 sign-ins from one
  address in a minute left 300 rows, until its bound.
- A proof for no exchange: charged as a hello.
- Unauthenticated input: a bound, declared JSON and a deadline stay each
  consumer's; both servers have them, pinned.

## 6. Rejected

- **`Cookie` and the request's reader inside `token`:** `net/http` would
  follow `token` into vif's page, and chess under Fiber could use neither.
- **Everything in root:** `net/http` cannot go there.
- **A store interface:** the rules live in a statement's `WHERE` and its
  transaction, which no interface enforces.
- **Sliding expiry in `Table`:** issue order would stop being expiry order.
- **Ending the oldest token when `Table` is full:** valid credentials would
  end other subjects' sessions. Within one subject's bound it is the kinder
  rule, and identity's choice.
- **A pepper, an HMAC or a slow hash at rest:** nothing at 256 random bits,
  and stored hashes would stop matching.
- **Decoding a token to compare its bytes:** decoding admits a second
  spelling; a hash looked up needs no constant-time comparison.
- **JWT, or registered claims in `signed`:** a body is its caller's.
- **Ed25519ctx for the domain:** the standard library's own separation, but
  vif's stored passes would stop verifying.
- **A base64 body, as JWS has it:** safe from a re-marshal, which a raw JSON
  body is not; it breaks vif's wire for a hazard the wire's known answer
  now pins.
- **A key id in a signed token:** four keys tried in turn cost less than a
  field to keep honest.
- **A spent set in two generations:** O(1) and no heap, but it held ended
  ids up to a span and refused fresh ones meanwhile.
- **A budget by the name guessed:** anyone could lock a name out.
- **`__Host-` or `__Secure-` cookie names:** the first needs `Path=/`, which
  neither consumer sets; the second adds nothing to `Secure`.
- **A module of its own for the limiter:** one more tag in every chain.

## 7. Open questions

1. vif: may its budgets become buckets? Its design §3.7 says fixed windows;
   the answer decides whether vif takes `limit`.
2. logwisp: may `/auth`'s hello become `client_first` when `login` lands?
   It gives one wire and one client, and breaks older dialers and copies of
   `scram.js`.
3. chess: `limit.Addr` as its limiter's key when v0.10.0 lands?
4. llmgate: bound its limiter's map itself, or take `limit`?
