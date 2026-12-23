# auth: one home for tokens and logins

Working design: the decisions and their reasons, where the
[README](../README.md) documents what they made. v0.7.0 landed `token`, `signed`
and `bearer`; v0.8.0 went to parameters a settings file can fill and to
hardening, v0.9.0 to [performance](performance.md), and v0.10.0 landed `limit`
and `login`. [todo.md](todo.md) holds what is owed.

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

## 2. What was written more than once

- **A limiter by client: five,** four with the rule that an IPv6 client is its
  /64. logwisp's became `limit`, and identity's `budget.go` went with it. chess
  keeps Fiber's windows and keys them by `limit.Addr`: keyed by whole addresses, a
  /64 held 2^64 budgets there. llmgate has its own still (§7).
- **vif keeps its own, `pkg/network`'s `Limiter`.** It is another mechanism for
  another place: fixed windows, a burst of the key's own, a table resized to the
  node's memory that ends its oldest row for a new key, since at a site's front
  door refusing would refuse the site, and one shared row for a /48 past its share.
- **The JSON SCRAM exchange over HTTP: two servers, three clients.** The servers'
  steps are `login`'s since v0.10.0. The clients are logwisp's `Token` and its
  `scram.js`, and vif's `SignIn`; one for all waits on one wire (§7).

## 3. `limit`

logwisp's table moved, with a wait, a key for a name and a table size. What
changed on the way, and why:

- **A bucket is one time,** when it is whole again: an attempt moves it on by
  1/`Rate`, and is refused where that would pass the burst's whole refill from
  now. No fraction drifts, `Wait` is exact to the nanosecond, and `Take` and
  `Wait` go by one function, so they never disagree.
- **Two orders in place of a sweep.** The clients without a slot rest in the
  order of their last attempt and the holds in the order they end, so a call
  reads the front alone. logwisp's table read every client under its lock, six
  times a refill.
- **A slot is freed once.** `Release` and `Hold` do nothing without a slot taken,
  and `Done` tells whether the client held the id, which is what tells a stray
  proof. `Hold` takes a life in place of an end: an end without a monotonic reading
  would have kept every later hold past a clock set back.
- **Limits that would not limit admit nobody,** and `Validate` says which: a zero
  `Limits`, a rate without a burst, a pool without slots, a value that is no
  number. A mistake then shows at the first request, never as a flood.
- **Keys** follow logwisp's rule, the fullest of the four: an IPv4 address;
  an IPv6 /64, link-local per zone; a NAT64 address as the IPv4 one it
  carries; and a /48 held to a sixteenth of a table's keys and of the pool
  its slots stand for, since its 65,536 /64s are free to whoever holds it.
- **A full table refuses a new client.** 65,536 addresses a refill, which sixteen
  /48s supply, shut new ones out for as long as they keep on; ending the client
  longest at rest instead would let them in, and hand every flooder a fresh budget.
  Closed is the choice for a login; vif's front door made the other (§2).
- Nothing is budgeted by the name a login guesses: anyone could lock a name
  out. A name's key is for what a login has proved, an account's joins.

## 4. `login`

The server's two steps under that limit, whatever carries them.

- **It owns only what the consumers share:** an attempt a hello, a slot held
  until the proof or the server's own handshake timeout, a stray proof charged as
  a hello is, one refusal for every failed proof, which reads as its cause for the
  log alone.
- **What differs stays the caller's, in sight:** the client's address
  (proxies), the binding (an option), what success issues and where (a
  `token.Table` or a row; the body or `bearer.Cookie`), `expires_in`,
  renewal, the wire's envelope and its error form.
- **The refund is the caller's call:** a success is refunded only where what
  it made is bounded for its subject.
- **`Scram` is a function,** since logwisp's server comes and goes with a reload.
- **`Refresh` runs in both steps, before the proof is checked.** identity looks
  the name up in its store there, one indexed read under the limit. In the hello
  alone it left a gap: a proof of a password reset meanwhile succeeded, and asking
  afterwards what the server holds did not catch it, as anyone's hello for the name
  had put the new credential in place between the two. Before the proof, a changed
  credential ends the exchange, and one that succeeds was made with what was read.
- **An address that changes between hello and proof** costs one attempt more and
  the first one's slot until the timeout: a proof cannot be told from a stray one
  by an address that did not begin it.

## 5. Hardening

How the packages are held:

- **Every guard has the test its removal fails,** and the removal is run:
  each guard is taken out in turn and the tests must name it.
- **A cost bound is pinned by what the code reads, never by a stopwatch.** A
  test that timed the no-scan bound missed its own guard's removal one run
  in three; the tests that replaced it age an entry out of its place and
  assert the front alone is read.
- **A model for what has an order.** `FuzzTable` makes any sequence of calls on a
  `limit.Table` and on a model that keeps no order, and holds the two to the same
  answers and the table's counts, orders and maps to one another.
- **A fuzz target for every parser,** and known answers for every wire
  another program already holds: identity's and chess's stored hashes, vif's
  passes, tickets and proofs.

For a login, each threat with what meets it:

- Telling a wrong password from an unknown name: decoy salts, one cost shown to
  all from the first hello on (`WithProfile`), and one `ErrFailed` for every
  refused proof.
- A challenge nobody answers: 30 s, `Abandon`, and a full handshake table
  that drops its oldest without a scan. A hello into 4,096 unanswered
  handshakes cost 64 µs before v0.7.0, and since then what one into none does.
- A flood of attempts from one holder of many addresses: the /64 and the
  /48 share.
- A table grown without bound: `Keys`, failing closed, and maps made anew once a
  flood has gone, which gives back its memory.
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
- **Base64 text in `Credential`'s own fields,** read by config: config would have
  to write it too, and toml's decoder would still take a list of numbers.
  `CredentialText` is the same table for every decoder there is.

## 7. Open questions

1. logwisp: may `/auth`'s hello become `client_first`, as identity names it? It
   wraps the hello in its chain hello (`{"logwisp":1,"scram":{…}}`) today; the
   proof step and both answers already agree. One wire gives one client, a function
   over the caller's round trip, and breaks older dialers and copies of `scram.js`.
2. llmgate: bound its limiter's map itself, or take `limit`?
