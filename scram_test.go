package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

func newTestScramClient(username, password string) *ScramClient {
	return NewScramClient(username, password, WithMinArgonCost(testArgonTime, testArgonMemory))
}

func newTestServer(t *testing.T) *ScramServer {
	t.Helper()
	s := NewScramServer()
	t.Cleanup(s.Stop)
	return s
}

func testCredential(t *testing.T, username, password string) *Credential {
	t.Helper()
	phcHash, err := HashPassword(password, cheapArgon...)
	noErr(t, err, "HashPassword")
	cred, err := MigrateFromPHC(username, password, phcHash)
	noErr(t, err, "MigrateFromPHC")
	return cred
}

func setupScram(t *testing.T) (*ScramServer, string, string, *Credential) {
	t.Helper()
	const username, password = "testuser", "SecurePassword123"
	cred := testCredential(t, username, password)
	s := newTestServer(t)
	noErr(t, s.AddCredential(cred), "AddCredential")
	return s, username, password, cred
}

// handshakeCount is how many handshakes the server holds, in its order and in
// its table alike
func handshakeCount(s *ScramServer) int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	n := 0
	for h := s.order.next; h != s.order; h = h.next {
		if h.next.prev != h || s.handshakes[h.challenge.FullNonce] != h {
			panic("the order holds a handshake the table does not, or a link one way")
		}
		n++
	}
	if n != len(s.handshakes) {
		panic(fmt.Sprintf("%d handshakes in order, %d in the table", n, len(s.handshakes)))
	}
	return n
}

// startHandshake drives a fresh client to the point where a proof is pending.
func startHandshake(t *testing.T, s *ScramServer, username, password string) ClientFinalRequest {
	t.Helper()
	c := newTestScramClient(username, password)
	first, err := c.StartAuthentication()
	noErr(t, err, "StartAuthentication")
	serverFirst, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
	noErr(t, err, "ProcessClientFirstMessage")
	final, err := c.ProcessServerFirstMessage(serverFirst)
	noErr(t, err, "ProcessServerFirstMessage")
	return final
}

func runHandshake(s *ScramServer, c *ScramClient) error {
	first, err := c.StartAuthentication()
	if err != nil {
		return err
	}
	serverFirst, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
	if err != nil {
		return err
	}
	final, err := c.ProcessServerFirstMessage(serverFirst)
	if err != nil {
		return err
	}
	serverFinal, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	if err != nil {
		return err
	}
	return c.VerifyServerFinalMessage(serverFinal)
}

func TestScramRoundtrip(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	noErr(t, runHandshake(s, newTestScramClient(user, pw)), "handshake")
	eq(t, handshakeCount(s), 0, "handshake retained after success")
}

func TestScramWrongPassword(t *testing.T) {
	s, user, _, _ := setupScram(t)
	errIs(t, runHandshake(s, newTestScramClient(user, "WrongPassword!!!")), ErrInvalidCredentials, "wrong password")
	eq(t, handshakeCount(s), 0, "handshake retained after failure")
}

func TestScramUnknownUser(t *testing.T) {
	s, _, _, cred := setupScram(t)
	c := newTestScramClient("unknown_user", "any_password")

	first, err := c.StartAuthentication()
	noErr(t, err, "StartAuthentication")

	serverFirst, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
	noErr(t, err, "unknown user must not be signalled at the first message")

	// the decoy must mirror the registered parameter shape
	eq(t, serverFirst.ArgonTime, cred.ArgonTime, "decoy time")
	eq(t, serverFirst.ArgonMemory, cred.ArgonMemory, "decoy memory")
	eq(t, serverFirst.ArgonThreads, cred.ArgonThreads, "decoy threads")
	decoySalt, err := base64.StdEncoding.DecodeString(serverFirst.Salt)
	noErr(t, err, "decoy salt decode")
	eq(t, len(decoySalt), len(cred.Salt), "decoy salt length")

	// stable across probes, distinct per username
	second, err := s.ProcessClientFirstMessage("unknown_user", "probe-2")
	noErr(t, err, "second probe")
	eq(t, second.Salt, serverFirst.Salt, "decoy salt must be deterministic")
	third, err := s.ProcessClientFirstMessage("other_unknown", "probe-3")
	noErr(t, err, "third probe")
	if third.Salt == serverFirst.Salt {
		t.Fatal("decoy salt is not username-bound")
	}

	// failure surfaces only at the proof step, as for a wrong password
	final, err := c.ProcessServerFirstMessage(serverFirst)
	noErr(t, err, "ProcessServerFirstMessage")
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrInvalidCredentials, "unknown user")
}

func TestScramDecoySaltIsolation(t *testing.T) {
	// the decoy key is per-instance: a shared decoy salt would be a global oracle
	// for account existence across a cluster.
	a, b := newTestServer(t), newTestServer(t)
	first, err := a.ProcessClientFirstMessage("ghost", "n1")
	noErr(t, err, "server a")
	second, err := b.ProcessClientFirstMessage("ghost", "n2")
	noErr(t, err, "server b")
	if first.Salt == second.Salt {
		t.Fatal("decoy salt is identical across server instances")
	}

	// with no credential registered the template is empty and defaults apply
	raw, err := base64.StdEncoding.DecodeString(first.Salt)
	noErr(t, err, "decode")
	eq(t, len(raw), DefaultArgonSaltLen, "fallback salt length")
	eq(t, first.ArgonTime, uint32(DefaultArgonTime), "fallback time")
	eq(t, first.ArgonMemory, uint32(DefaultArgonMemory), "fallback memory")
	eq(t, first.ArgonThreads, uint8(DefaultArgonThreads), "fallback threads")
}

// A decoy salt is one HMAC of the name after another, to the length the
// credentials' salts have. These are v0.8.0's bytes: under a kept key an
// unknown name whose salt changed with a version would stand out from the known.
func TestScramDecoySaltKnownAnswer(t *testing.T) {
	const want = "UbZBTLrCv26V7bMYhZ/MmjHnFaT9jldaTySvIEJoA3RG2dDIw5iQt+y2mntHmSfFn6WX7j70Cv8/TzZy7i0X8A=="
	s, err := NewScramServerWithDecoyKey(bytes.Repeat([]byte{1}, MinDecoyKeyLen))
	noErr(t, err, "server")
	defer s.Stop()
	cred := testCredential(t, "u", "SecurePassword123")
	cred.Salt = make([]byte, MaxArgonSaltLen)
	noErr(t, s.AddCredential(cred), "AddCredential")
	for range 2 {
		msg, err := s.ProcessClientFirstMessage("mallory", "n")
		noErr(t, err, "first message")
		eq(t, msg.Salt, want, "decoy salt")
	}
}

func TestScramReplayAndUnknownNonce(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	final := startHandshake(t, s, user, pw)

	_, err := s.ProcessClientFinalMessage("this-is-a-bad-nonce", final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "unknown nonce")

	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	noErr(t, err, "first proof")

	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "replayed proof")
}

func TestScramProofBinding(t *testing.T) {
	// A proof commits to its own auth message; moving it to another live
	// handshake for the same user must fail.
	s, user, pw, _ := setupScram(t)
	a := startHandshake(t, s, user, pw)
	b := startHandshake(t, s, user, pw)

	_, err := s.ProcessClientFinalMessage(a.FullNonce, b.ClientProof)
	errIs(t, err, ErrInvalidCredentials, "cross-handshake proof")

	// the rejected attempt consumed handshake a but left b intact
	_, err = s.ProcessClientFinalMessage(a.FullNonce, a.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "handshake a consumed")
	_, err = s.ProcessClientFinalMessage(b.FullNonce, b.ClientProof)
	noErr(t, err, "handshake b unaffected")
}

// The binding enters both AuthMessages, so peers authenticate only when they
// derive identical bytes; a one-sided binding fails instead of downgrading.
func TestScramChannelBinding(t *testing.T) {
	a, b, max := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 32), bytes.Repeat([]byte{3}, MaxChannelBindingLen)
	cases := []struct {
		name           string
		client, server []ExchangeOption
		ok             bool
	}{
		{"matching", []ExchangeOption{WithChannelBinding(a)}, []ExchangeOption{WithChannelBinding(a)}, true},
		{"matching at the 64-byte limit", []ExchangeOption{WithChannelBinding(max)}, []ExchangeOption{WithChannelBinding(max)}, true},
		{"mismatched", []ExchangeOption{WithChannelBinding(a)}, []ExchangeOption{WithChannelBinding(b)}, false},
		{"client only", []ExchangeOption{WithChannelBinding(a)}, nil, false},
		{"server only", nil, []ExchangeOption{WithChannelBinding(a)}, false},
	}
	s, user, pw, _ := setupScram(t)
	for _, tc := range cases {
		c := newTestScramClient(user, pw)
		first, err := c.StartAuthentication()
		noErr(t, err, tc.name+": start")
		challenge, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
		noErr(t, err, tc.name+": client first")
		proof, err := c.ProcessServerFirstMessage(challenge, tc.client...)
		noErr(t, err, tc.name+": server first")
		final, err := s.ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof, tc.server...)
		if !tc.ok {
			errIs(t, err, ErrInvalidCredentials, tc.name)
			continue
		}
		noErr(t, err, tc.name+": client final")
		noErr(t, c.VerifyServerFinalMessage(final), tc.name+": server final")
	}
}

// Known-answer proofs pin the AuthMessage wire format: the unbound value is the
// one v0.4.1 produced, so older peers keep interoperating, and the bound form
// cannot drift while both sides change in step.
func TestScramProofKnownAnswers(t *testing.T) {
	msg := ServerFirstMessage{
		FullNonce: "client-nonce" + "server-nonce", Salt: base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{7}, 16)),
		ArgonTime: 1, ArgonMemory: 8, ArgonThreads: 1,
	}
	for _, tc := range []struct {
		name string
		opts []ExchangeOption
		want string
	}{
		{"unbound", nil, "JCVOdKAYwVu3YZx+6nfRfBUcnsTCgydOchnQq1G7Ry0="},
		{"bound", []ExchangeOption{WithChannelBinding(bytes.Repeat([]byte{9}, 32))}, "uhfWaHDQ4yUIcY3qWbaFhBBXWO+HtBlujy7z9u92a20="},
	} {
		c := NewScramClient("alice", "password123", WithMinArgonCost(1, 8))
		_, err := c.StartAuthentication()
		noErr(t, err, tc.name+": start")
		c.clientNonce = "client-nonce"
		proof, err := c.ProcessServerFirstMessage(msg, tc.opts...)
		noErr(t, err, tc.name)
		eq(t, proof.ClientProof, tc.want, tc.name+": proof")
	}
}

// An empty or oversized binding is a caller bug, refused rather than treated as
// "unbound". The server keeps its handshake; the client is consumed, as on any
// client error.
func TestScramChannelBindingLength(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	for _, cb := range [][]byte{nil, {}, make([]byte, MaxChannelBindingLen+1)} {
		c := newTestScramClient(user, pw)
		first, err := c.StartAuthentication()
		noErr(t, err, "start")
		challenge, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
		noErr(t, err, "client first")
		_, err = s.ProcessClientFinalMessage(challenge.FullNonce, "", WithChannelBinding(cb))
		errIs(t, err, ErrSCRAMChannelBinding, "server binding length")
		_, err = c.ProcessServerFirstMessage(challenge, WithChannelBinding(cb))
		errIs(t, err, ErrSCRAMChannelBinding, "client binding length")
		_, err = c.ProcessServerFirstMessage(challenge, WithChannelBinding([]byte{1}))
		errIs(t, err, ErrSCRAMInvalidState, "client state survived a binding error")
	}
	eq(t, handshakeCount(s), 3, "server consumed a handshake on a binding error")
}

func TestScramProofEncoding(t *testing.T) {
	s, user, pw, _ := setupScram(t)

	cases := []struct {
		name  string
		proof string
		want  error
	}{
		{"not base64", "!!!not base64!!!", ErrSCRAMInvalidProof},
		{"empty", "", ErrSCRAMInvalidProofLen},
		{"short", base64.StdEncoding.EncodeToString(make([]byte, 16)), ErrSCRAMInvalidProofLen},
		{"long", base64.StdEncoding.EncodeToString(make([]byte, sha256.Size+1)), ErrSCRAMInvalidProofLen},
		{"trailing bits", strings.Repeat("A", 42) + "B=", ErrSCRAMInvalidProof},
		{"zeroed", base64.StdEncoding.EncodeToString(make([]byte, sha256.Size)), ErrInvalidCredentials},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			final := startHandshake(t, s, user, pw)
			_, err := s.ProcessClientFinalMessage(final.FullNonce, tc.proof)
			errIs(t, err, tc.want, tc.name)
		})
	}
}

func TestScramVerifyInProgress(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	final := startHandshake(t, s, user, pw)

	s.mu.RLock()
	state := s.handshakes[final.FullNonce]
	s.mu.RUnlock()
	if state == nil {
		t.Fatal("handshake not registered")
	}

	state.verifying.Store(1)
	_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMVerifyInProgress, "concurrent verification")

	// the rejected attempt must not consume the handshake
	state.verifying.Store(0)
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	noErr(t, err, "retry after release")
}

func TestScramTimeouts(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	final := startHandshake(t, s, user, pw)

	s.mu.Lock()
	s.handshakes[final.FullNonce].createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
	s.mu.Unlock()

	_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMTimeout, "server-side timeout")
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "expired handshake consumed")

	// client-side clock
	c := newTestScramClient(user, pw)
	_, err = c.StartAuthentication()
	noErr(t, err, "StartAuthentication")
	c.startTime = time.Now().Add(-2 * ScramHandshakeTimeout)

	_, err = c.ProcessServerFirstMessage(ServerFirstMessage{
		FullNonce:   "n",
		Salt:        base64.StdEncoding.EncodeToString(make([]byte, 16)),
		ArgonTime:   testArgonTime,
		ArgonMemory: testArgonMemory, ArgonThreads: testArgonThreads,
	})
	errIs(t, err, ErrSCRAMTimeout, "client timeout on server-first")

	c.state = scramClientAwaitFinal
	c.startTime = time.Now().Add(-2 * ScramHandshakeTimeout)
	c.authMessage = []byte("seeded")
	c.serverKey = make([]byte, sha256.Size)
	errIs(t, c.VerifyServerFinalMessage(ServerFinalMessage{}), ErrSCRAMTimeout, "client timeout on server-final")
}

func TestScramCleanup(t *testing.T) {
	s, user, _, _ := setupScram(t)
	for i := range 5 {
		_, err := s.ProcessClientFirstMessage(user, fmt.Sprintf("client-nonce-%d", i))
		noErr(t, err, "first message")
	}
	eq(t, handshakeCount(s), 5, "registered handshakes")

	s.mu.Lock()
	h := s.order.next
	for range 3 { // the oldest three: the order is by age
		h.createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
		h = h.next
	}
	s.mu.Unlock()

	s.cleanupExpiredHandshakes()
	eq(t, handshakeCount(s), 2, "after sweep")

	// a handshake under verification survives the sweep regardless of age
	s.mu.Lock()
	for _, state := range s.handshakes {
		state.createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
		state.verifying.Store(1)
	}
	s.mu.Unlock()

	s.cleanupExpiredHandshakes()
	eq(t, handshakeCount(s), 2, "verifying handshakes must not be evicted")
}

// A full handshake table drops its oldest open handshake, so challenges nobody
// answers cannot shut new logins out; known and unknown users fare alike, and
// only a table whose every handshake is being verified refuses.
func TestScramFullTableDropsItsOldestHandshake(t *testing.T) {
	s, user, _, _ := setupScram(t)
	var first string
	for i := range ScramMaxHandshakes {
		msg, err := s.ProcessClientFirstMessage(user, fmt.Sprintf("n-%d", i))
		noErr(t, err, "first message")
		if i == 0 {
			first = msg.FullNonce
		}
	}
	_, err := s.ProcessClientFirstMessage(user, "overflow")
	noErr(t, err, "known user at capacity")
	eq(t, handshakeCount(s), ScramMaxHandshakes, "one in, one out")
	_, err = s.ProcessClientFinalMessage(first, "proof")
	errIs(t, err, ErrSCRAMInvalidNonce, "oldest dropped")
	_, err = s.ProcessClientFirstMessage("ghost", "overflow")
	noErr(t, err, "unknown user at capacity")

	s.mu.Lock()
	for _, state := range s.handshakes {
		state.verifying.Store(1)
	}
	s.mu.Unlock()
	_, err = s.ProcessClientFirstMessage(user, "verifying")
	errIs(t, err, ErrSCRAMTooManyHandshakes, "every handshake being verified")

	s.mu.Lock()
	for _, state := range s.handshakes {
		state.createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
		state.verifying.Store(0)
	}
	s.mu.Unlock()
	_, err = s.ProcessClientFirstMessage(user, "after-sweep")
	noErr(t, err, "capacity reclaimed by the opportunistic sweep")
	eq(t, handshakeCount(s), 1, "all expired slots reclaimed")
}

// A server's table and timeout are its own where options give them: the table
// drops its oldest at the limit set, and a handshake lives as long as the
// timeout set, by a hello's sweep and by the proof alike
func TestScramServerOptionsReplaceThePackageLimits(t *testing.T) {
	const user, pw = "u", "SecurePassword123"
	cred := testCredential(t, user, pw)
	serve := func(opt ScramServerOption) *ScramServer {
		s := NewScramServer(nil, opt)
		t.Cleanup(s.Stop)
		noErr(t, s.AddCredential(cred), "AddCredential")
		return s
	}
	pending := func(s *ScramServer, age time.Duration) ClientFinalRequest {
		final := startHandshake(t, s, user, pw)
		s.mu.Lock()
		s.handshakes[final.FullNonce].createdAt = time.Now().Add(-age)
		s.mu.Unlock()
		return final
	}

	two := serve(WithHandshakeLimit(2))
	oldest, err := two.ProcessClientFirstMessage(user, "n0")
	noErr(t, err, "hello")
	for _, nonce := range []string{"n1", "n2"} {
		_, err = two.ProcessClientFirstMessage(user, nonce)
		noErr(t, err, "hello")
	}
	eq(t, handshakeCount(two), 2, "a table of two")
	_, err = two.ProcessClientFinalMessage(oldest.FullNonce, "proof")
	errIs(t, err, ErrSCRAMInvalidNonce, "the oldest dropped at the limit")

	// 45 s is past the package's timeout and inside a minute
	long := serve(WithHandshakeTimeout(time.Minute))
	final := pending(long, 45*time.Second)
	_, err = long.ProcessClientFirstMessage(user, "later")
	noErr(t, err, "hello")
	eq(t, handshakeCount(long), 2, "a hello's sweep under a longer timeout")
	_, err = long.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	noErr(t, err, "a proof under a longer timeout")

	// 15 s is inside the package's timeout and past ten seconds
	short := serve(WithHandshakeTimeout(10 * time.Second))
	final = pending(short, 15*time.Second)
	_, err = short.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMTimeout, "a proof under a shorter timeout")
	pending(short, 15*time.Second)
	_, err = short.ProcessClientFirstMessage(user, "later")
	noErr(t, err, "hello")
	eq(t, handshakeCount(short), 1, "a hello's sweep under a shorter timeout")
}

// An option outside its range makes no server: NewScramServerWithDecoyKey
// says so, and the server NewScramServer returns says so at every step and
// has nothing to stop, no goroutine having started for either
func TestScramServerRefusesAnOptionOutOfItsRange(t *testing.T) {
	cred := testCredential(t, "u", "SecurePassword123")
	key := make([]byte, MinDecoyKeyLen)
	before := runtime.NumGoroutine()
	for name, opt := range map[string]ScramServerOption{
		"no handshakes":       WithHandshakeLimit(0),
		"too many handshakes": WithHandshakeLimit(maxHandshakeLimit + 1),
		"no timeout":          WithHandshakeTimeout(0),
		"a negative timeout":  WithHandshakeTimeout(-time.Second),
		"too long a timeout":  WithHandshakeTimeout(maxHandshakeTimeout + 1),
	} {
		s, err := NewScramServerWithDecoyKey(key, opt)
		errIs(t, err, ErrSCRAMServerOption, name)
		if s != nil {
			t.Fatalf("%s: a server was made", name)
		}
		s = NewScramServer(opt)
		errIs(t, s.AddCredential(cred), ErrSCRAMServerOption, name+": a credential")
		_, err = s.ProcessClientFirstMessage("u", "n")
		errIs(t, err, ErrSCRAMServerOption, name+": a hello")
		_, err = s.ProcessClientFinalMessage("n", "proof")
		errIs(t, err, ErrSCRAMServerOption, name+": a proof")
		s.Abandon("n")
		s.RemoveCredential("u")
		s.Stop()
	}
	// at most: an earlier test's goroutine may still be ending
	isTrue(t, runtime.NumGoroutine() <= before, "no goroutine left by a refused option")
	s, err := NewScramServerWithDecoyKey(key, WithHandshakeLimit(1), WithHandshakeLimit(maxHandshakeLimit),
		WithHandshakeTimeout(time.Nanosecond), WithHandshakeTimeout(maxHandshakeTimeout))
	noErr(t, err, "the ends of both ranges")
	s.Stop()
}

func TestScramNonceUniqueness(t *testing.T) {
	s, user, _, _ := setupScram(t)
	seen := make(map[string]struct{}, 256)
	for range 256 {
		// a fixed client nonce must not produce a fixed full nonce
		msg, err := s.ProcessClientFirstMessage(user, "fixed-client-nonce")
		noErr(t, err, "first message")
		if _, dup := seen[msg.FullNonce]; dup {
			t.Fatalf("duplicate full nonce: %s", msg.FullNonce)
		}
		seen[msg.FullNonce] = struct{}{}
	}
}

func TestScramStopIdempotent(t *testing.T) {
	s := NewScramServer()
	s.Stop()
	s.Stop() // stopOnce must absorb the second close
}

func TestScramClientState(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	c := newTestScramClient(user, pw)
	_, err := c.ProcessServerFirstMessage(ServerFirstMessage{})
	errIs(t, err, ErrSCRAMInvalidState, "challenge before start")
	errIs(t, c.VerifyServerFinalMessage(ServerFinalMessage{}), ErrSCRAMInvalidState, "final before start")
	for _, mode := range []string{"valid", "forged", "malformed", "wrong identity", "restart"} {
		t.Run(mode, func(t *testing.T) {
			first, err := c.StartAuthentication()
			noErr(t, err, "start")
			challenge, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
			noErr(t, err, "challenge")
			proof, err := c.ProcessServerFirstMessage(challenge)
			noErr(t, err, "proof")
			final, err := s.ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof)
			noErr(t, err, "final")
			switch mode {
			case "forged":
				final.ServerSignature = base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))
			case "malformed":
				final.ServerSignature = "!!!"
			case "wrong identity":
				final.Username = "other"
			case "restart":
				_, err := c.StartAuthentication()
				noErr(t, err, "restart")
			}
			err = c.VerifyServerFinalMessage(final)
			if mode == "valid" {
				noErr(t, err, "valid signature")
			} else if mode == "restart" {
				errIs(t, err, ErrSCRAMInvalidState, "old final after restart")
			} else {
				errIs(t, err, ErrSCRAMServerAuthFailed, "invalid signature")
			}
			errIs(t, c.VerifyServerFinalMessage(final), ErrSCRAMInvalidState, "consumed state")
			if c.serverKey != nil {
				t.Fatal("server key retained")
			}
		})
	}
}

func TestScramClientRejectsBadServerFirst(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*ServerFirstMessage)
		want   error
	}{
		{"nonce prefix", func(m *ServerFirstMessage) { m.FullNonce = "unrelated" }, ErrSCRAMInvalidNonce},
		{"nonce no suffix", func(m *ServerFirstMessage) { m.FullNonce = strings.TrimSuffix(m.FullNonce, "server") }, ErrSCRAMInvalidNonce},
		{"nonce delimiter", func(m *ServerFirstMessage) { m.FullNonce += ",r=x" }, ErrSCRAMInvalidNonce},
		{"nonce oversized", func(m *ServerFirstMessage) { m.FullNonce += strings.Repeat("x", MaxFullNonceLen) }, ErrSCRAMInvalidNonce},
		{"salt encoding", func(m *ServerFirstMessage) { m.Salt = "!!!" }, ErrSCRAMInvalidSalt},
		{"salt short", func(m *ServerFirstMessage) { m.Salt = base64.StdEncoding.EncodeToString(make([]byte, 15)) }, ErrSCRAMSaltTooShort},
		{"salt oversized", func(m *ServerFirstMessage) { m.Salt = strings.Repeat("A", 10000) }, ErrSCRAMInvalidSalt},
		{"zero time", func(m *ServerFirstMessage) { m.ArgonTime = 0 }, ErrSCRAMZeroParams},
		{"zero threads", func(m *ServerFirstMessage) { m.ArgonThreads = 0 }, ErrSCRAMZeroParams},
		{"low memory", func(m *ServerFirstMessage) { m.ArgonMemory = 1 }, ErrSCRAMZeroParams},
		{"high memory", func(m *ServerFirstMessage) { m.ArgonMemory = MaxVerifyArgonMemory + 1 }, ErrSCRAMParamsTooLarge},
		{"high work", func(m *ServerFirstMessage) { m.ArgonMemory = MaxVerifyArgonMemory; m.ArgonTime = MaxVerifyArgonTime }, ErrSCRAMParamsTooLarge},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := newTestScramClient("u", "SecurePassword123")
			first, err := c.StartAuthentication()
			noErr(t, err, "start")
			msg := ServerFirstMessage{FullNonce: first.ClientNonce + "server", Salt: base64.StdEncoding.EncodeToString(make([]byte, 16)), ArgonTime: testArgonTime, ArgonMemory: testArgonMemory, ArgonThreads: testArgonThreads}
			tc.mutate(&msg)
			_, err = c.ProcessServerFirstMessage(msg)
			errIs(t, err, tc.want, tc.name)
			_, err = c.ProcessServerFirstMessage(msg)
			errIs(t, err, ErrSCRAMInvalidState, "failure consumed state")
		})
	}
}

func TestScramClientOversizedPassword(t *testing.T) {
	c := newTestScramClient("u", strings.Repeat("a", MaxPasswordLen+1))
	_, err := c.StartAuthentication()
	errIs(t, err, ErrPasswordTooLong, "oversized password rejected before the KDF")
}

func TestServerFirstMessageMarshal(t *testing.T) {
	// the auth message binds this exact encoding; changes break every client
	msg := ServerFirstMessage{
		FullNonce: "abc", Salt: "c2FsdA==",
		ArgonTime: 3, ArgonMemory: 65536, ArgonThreads: 4,
	}
	eq(t, msg.Marshal(), "r=abc,s=c2FsdA==,t=3,m=65536,p=4", "marshal")
}

func TestScramMigratedNonStandardDigest(t *testing.T) {
	// MigrateFromPHC falls back to DeriveCredential for digests other than 32
	// bytes; the resulting credential must still complete a handshake.
	const user, pw = "legacy", "SecurePassword123"
	cred, err := MigrateFromPHC(user, pw, phcFor(pw, []byte("0123456789abcdef"), 20))
	noErr(t, err, "MigrateFromPHC")
	eq(t, len(cred.StoredKey), sha256.Size, "stored key length")

	s := newTestServer(t)
	noErr(t, s.AddCredential(cred), "AddCredential")
	noErr(t, runHandshake(s, newTestScramClient(user, pw)), "handshake with migrated credential")
}

func TestDeriveCredential(t *testing.T) {
	const pw = "SecurePassword123"
	salt := make([]byte, 16)
	for i := range salt {
		salt[i] = byte(i)
	}

	first, err := DeriveCredential("u", pw, salt, testArgonTime, testArgonMemory, testArgonThreads)
	noErr(t, err, "DeriveCredential")
	second, err := DeriveCredential("u", pw, salt, testArgonTime, testArgonMemory, testArgonThreads)
	noErr(t, err, "DeriveCredential repeat")
	eqBytes(t, first.StoredKey, second.StoredKey, "deterministic stored key")
	eqBytes(t, first.ServerKey, second.ServerKey, "deterministic server key")

	salted := argon2.IDKey([]byte(pw), salt, testArgonTime, testArgonMemory, testArgonThreads, DefaultArgonKeyLen)
	want := sha256.Sum256(computeHMAC(salted, []byte("Client Key")))
	eqBytes(t, first.StoredKey, want[:], "stored key derivation")
	eqBytes(t, first.ServerKey, computeHMAC(salted, []byte("Server Key")), "server key derivation")
	if bytes.Equal(first.StoredKey, salted) || bytes.Equal(first.ServerKey, salted) {
		t.Fatal("credential exposes the salted password")
	}

	// a different password must not collide
	other, err := DeriveCredential("u", pw+"x", salt, testArgonTime, testArgonMemory, testArgonThreads)
	noErr(t, err, "DeriveCredential other password")
	if bytes.Equal(first.StoredKey, other.StoredKey) {
		t.Fatal("stored key is independent of the password")
	}

	_, err = DeriveCredential("u", pw, make([]byte, 15), testArgonTime, testArgonMemory, testArgonThreads)
	errIs(t, err, ErrSCRAMSaltTooShort, "short salt")

	for _, p := range []struct {
		time, memory uint32
		threads      uint8
	}{{0, testArgonMemory, 1}, {1, 0, 1}, {1, testArgonMemory, 0}} {
		_, err = DeriveCredential("u", pw, salt, p.time, p.memory, p.threads)
		errIs(t, err, ErrSCRAMZeroParams, "zero parameter")
	}

	_, err = DeriveCredential("u", strings.Repeat("a", MaxPasswordLen+1), salt,
		testArgonTime, testArgonMemory, testArgonThreads)
	errIs(t, err, ErrPasswordTooLong, "oversized password")
}

func TestCredentialExportImportRoundTrip(t *testing.T) {
	cred := testCredential(t, "roundtrip", "SecurePassword123")

	imported, err := ImportCredential(cred.Export())
	noErr(t, err, "ImportCredential")
	eq(t, imported.Username, cred.Username, "username")
	eqBytes(t, imported.Salt, cred.Salt, "salt")
	eq(t, imported.ArgonTime, cred.ArgonTime, "time")
	eq(t, imported.ArgonMemory, cred.ArgonMemory, "memory")
	eq(t, imported.ArgonThreads, cred.ArgonThreads, "threads")
	eqBytes(t, imported.StoredKey, cred.StoredKey, "stored key")
	eqBytes(t, imported.ServerKey, cred.ServerKey, "server key")

	// JSON transport converts every number to float64
	raw, err := json.Marshal(cred.Export())
	noErr(t, err, "marshal")
	var decoded map[string]any
	noErr(t, json.Unmarshal(raw, &decoded), "unmarshal")
	viaJSON, err := ImportCredential(decoded)
	noErr(t, err, "import via JSON")
	eq(t, viaJSON.ArgonMemory, cred.ArgonMemory, "memory via JSON")
	eqBytes(t, viaJSON.StoredKey, cred.StoredKey, "stored key via JSON")

	// int-typed input, as produced by YAML and TOML decoders
	m := cred.Export()
	m["argon_time"] = int(cred.ArgonTime)
	m["argon_memory"] = int(cred.ArgonMemory)
	m["argon_threads"] = int(cred.ArgonThreads)
	viaInt, err := ImportCredential(m)
	noErr(t, err, "import from int-typed map")
	eq(t, viaInt.ArgonThreads, cred.ArgonThreads, "threads via int")

	// an imported credential must still authenticate
	s := newTestServer(t)
	noErr(t, s.AddCredential(imported), "AddCredential")
	noErr(t, runHandshake(s, newTestScramClient("roundtrip", "SecurePassword123")), "handshake after import")
}

// encoding/json writes a credential in Export's form and reads that form
// back, so a JSON body needs no map; of TOML the tags name the scalars under
// the same keys and leave out the bytes, which are text through Export alone
func TestCredentialJSONIsTheExportForm(t *testing.T) {
	cred := testCredential(t, "u", "SecurePassword123")
	raw, err := json.Marshal(cred)
	noErr(t, err, "marshal the struct")
	var asMap map[string]any
	noErr(t, json.Unmarshal(raw, &asMap), "unmarshal")
	imported, err := ImportCredential(asMap)
	noErr(t, err, "ImportCredential of the struct's JSON")
	isTrue(t, reflect.DeepEqual(imported, cred), "the struct's JSON imports as the credential")

	raw, err = json.Marshal(cred.Export())
	noErr(t, err, "marshal Export")
	var decoded Credential
	noErr(t, json.Unmarshal(raw, &decoded), "unmarshal into the struct")
	isTrue(t, reflect.DeepEqual(&decoded, cred), "Export's JSON decodes as the credential")

	typ := reflect.TypeFor[Credential]()
	for i := range typ.NumField() {
		field, want := typ.Field(i), typ.Field(i).Tag.Get("json")
		if field.Type.Kind() == reflect.Slice {
			want = "-"
		}
		eq(t, field.Tag.Get("toml"), want, field.Name+"'s toml tag")
	}
}

// CredentialText is the table Export writes, field by field under its keys, so
// any decoder that reads text and whole numbers fills it; what it holds is
// checked as ImportCredential checks a map
func TestCredentialTextIsTheExportForm(t *testing.T) {
	cred := testCredential(t, "u", "SecurePassword123")
	form, typ := cred.Export(), reflect.TypeFor[CredentialText]()
	var text CredentialText
	for i := range typ.NumField() {
		field := typ.Field(i)
		eq(t, field.Tag.Get("toml"), field.Tag.Get("json"), field.Name+"'s toml key")
		value, ok := form[field.Tag.Get("toml")]
		isTrue(t, ok, field.Name+" is a key of Export's")
		reflect.ValueOf(&text).Elem().Field(i).Set(reflect.ValueOf(value)) // panics on another type
	}
	eq(t, typ.NumField(), len(form), "keys")
	read, err := text.Credential()
	noErr(t, err, "Credential")
	isTrue(t, reflect.DeepEqual(read, cred), "the text reads as the credential")

	for name, c := range map[string]struct {
		change func(*CredentialText)
		want   error
	}{
		"nothing":            {func(c *CredentialText) { *c = CredentialText{} }, ErrSCRAMInvalidUsername},
		"no salt":            {func(c *CredentialText) { c.Salt = "" }, ErrSCRAMSaltTooShort},
		"a salt of no text":  {func(c *CredentialText) { c.Salt = "?" }, ErrCredInvalidSalt},
		"a salt too long":    {func(c *CredentialText) { c.Salt = strings.Repeat("AAAA", 22) }, ErrCredInvalidSalt},
		"a line break":       {func(c *CredentialText) { c.Salt += "\n" }, ErrCredInvalidSalt},
		"no cost":            {func(c *CredentialText) { c.ArgonTime = 0 }, ErrSCRAMZeroParams},
		"no stored key":      {func(c *CredentialText) { c.StoredKey = "" }, ErrCredInvalidStoredKey},
		"another stored key": {func(c *CredentialText) { c.StoredKey = "?" }, ErrCredInvalidStoredKey},
		"no server key":      {func(c *CredentialText) { c.ServerKey = "" }, ErrCredInvalidServerKey},
		"another server key": {func(c *CredentialText) { c.ServerKey = "?" }, ErrCredInvalidServerKey},
	} {
		changed := text
		c.change(&changed)
		_, err := changed.Credential()
		errIs(t, err, c.want, name)
	}
}

// A credential the server has already changes nothing when it is added, so a
// caller adds what its store holds at every login and ends nobody's; one that
// differs in any byte replaces it and ends the user's pending handshakes
func TestAddingTheSameCredentialEndsNothing(t *testing.T) {
	s, cred := newTestServer(t), testCredential(t, "u", "SecurePassword123")
	noErr(t, s.AddCredential(cred), "AddCredential")
	pending := func() string {
		challenge, err := s.ProcessClientFirstMessage("u", "n")
		noErr(t, err, "hello")
		return challenge.FullNonce
	}
	nonce := pending()
	noErr(t, s.AddCredential(cred), "again")
	eq(t, s.HandshakeUser(nonce), "u", "the pending handshake's user")
	for name, change := range map[string]func(*Credential){
		"salt":       func(c *Credential) { c.Salt = make([]byte, len(c.Salt)) },
		"stored key": func(c *Credential) { c.StoredKey = make([]byte, len(c.StoredKey)) },
		"server key": func(c *Credential) { c.ServerKey = make([]byte, len(c.ServerKey)) },
	} {
		noErr(t, s.AddCredential(cred), "restore")
		nonce, other := pending(), *cred
		change(&other)
		noErr(t, s.AddCredential(&other), "another "+name)
		eq(t, s.HandshakeUser(nonce), "", "a handshake pending under another "+name)
	}
}

// HandshakeUser names whom a pending handshake was opened for, known or not, and
// nobody once it has ended
func TestAHandshakeNamesItsUserWhileItIsPending(t *testing.T) {
	s := newTestServer(t)
	challenge, err := s.ProcessClientFirstMessage("nobody", "n")
	noErr(t, err, "hello")
	eq(t, s.HandshakeUser(challenge.FullNonce), "nobody", "pending")
	eq(t, s.HandshakeUser("another"), "", "no handshake's nonce")
	s.Abandon(challenge.FullNonce)
	eq(t, s.HandshakeUser(challenge.FullNonce), "", "abandoned")
}

// WithProfile has a server without a credential show an unknown name the cost its
// users will have, and refuse a first credential of any other
func TestAProfileHoldsBeforeTheFirstCredential(t *testing.T) {
	cost := Cost{Time: testArgonTime, Memory: testArgonMemory, Threads: testArgonThreads}
	s := NewScramServer(WithProfile(cost))
	defer s.Stop()
	shown := func() Cost {
		c, err := s.ProcessClientFirstMessage("nobody", "n")
		noErr(t, err, "hello")
		return Cost{Time: c.ArgonTime, Memory: c.ArgonMemory, Threads: c.ArgonThreads}
	}
	eq(t, shown(), cost, "an unknown name's cost")
	cred := testCredential(t, "u", "SecurePassword123")
	for name, change := range map[string]func(*Credential){
		"cost": func(c *Credential) { c.ArgonTime++ },
		"salt": func(c *Credential) { c.Salt = make([]byte, len(c.Salt)+1) },
	} {
		other := *cred
		change(&other)
		errIs(t, s.AddCredential(&other), ErrSCRAMCredentialProfile, "a first credential of another "+name)
	}
	noErr(t, s.AddCredential(cred), "one of the profile")
	eq(t, shown(), cost, "an unknown name's cost beside it")
	_, err := NewScramServerWithDecoyKey(make([]byte, MinDecoyKeyLen), WithProfile(Cost{}))
	errIs(t, err, ErrSCRAMServerOption, "no cost")
	errIs(t, err, ErrSCRAMZeroParams, "no cost, its reason")
}

// Removing a name that has no credential ends no handshake: it is answered as
// an unknown name's always is, and nothing is searched for one
func TestRemovingAnUnknownNameEndsNothing(t *testing.T) {
	s := newTestServer(t)
	noErr(t, s.AddCredential(testCredential(t, "u", "SecurePassword123")), "AddCredential")
	challenge, err := s.ProcessClientFirstMessage("nobody", "n")
	noErr(t, err, "hello")
	s.RemoveCredential("nobody")
	_, err = s.ProcessClientFinalMessage(challenge.FullNonce, base64.StdEncoding.EncodeToString(make([]byte, 32)))
	errIs(t, err, ErrInvalidCredentials, "the unknown name's proof")
}

// A key Export does not write is refused by name, one name and the same each
// time, before anything is called missing: a misspelled key is the fault. The
// name is cut at 64 runes: where a peer wrote the map, the length is its choice.
func TestImportCredentialRefusesAnUnknownKey(t *testing.T) {
	m := testCredential(t, "u", "SecurePassword123").Export()
	delete(m, "argon_time")
	m["stray"], m["argon_tiem"] = "x", 3
	_, err := ImportCredential(m)
	errIs(t, err, ErrCredUnknownKey, "stray keys")
	isTrue(t, strings.Contains(err.Error(), `unknown key "argon_tiem"`), "the key named: "+err.Error())

	_, err = ImportCredential(map[string]any{strings.Repeat("k", 65): 1})
	isTrue(t, strings.HasSuffix(err.Error(), ` "`+strings.Repeat("k", 64)+`"`), "a long name cut: "+err.Error())
}

// One profile is one cost and one salt length, whoever the credentials name
func TestSameProfileIsCostAndSaltLength(t *testing.T) {
	a, b := testCredential(t, "a", "SecurePassword123"), testCredential(t, "b", "AnotherPassword456")
	isTrue(t, a.SameProfile(b), "two users of one cost")
	for name, change := range map[string]func(*Credential){
		"time":        func(c *Credential) { c.ArgonTime++ },
		"memory":      func(c *Credential) { c.ArgonMemory++ },
		"threads":     func(c *Credential) { c.ArgonThreads++ },
		"salt length": func(c *Credential) { c.Salt = make([]byte, len(c.Salt)+1) },
	} {
		other := *b
		change(&other)
		isTrue(t, !a.SameProfile(&other), "another "+name)
	}
	isTrue(t, !a.SameProfile(nil) && !(*Credential)(nil).SameProfile(a), "no credential, either way round")
}

func TestImportCredentialErrors(t *testing.T) {
	cred := testCredential(t, "u", "SecurePassword123")
	with := func(mutate func(map[string]any)) map[string]any {
		m := cred.Export()
		mutate(m)
		return m
	}
	b64 := func(n int) string { return base64.StdEncoding.EncodeToString(make([]byte, n)) }

	cases := []struct {
		name string
		data map[string]any
		want error
	}{
		{"empty map", map[string]any{}, ErrCredMissingUsername},
		{"username wrong type", with(func(m map[string]any) { m["username"] = 42 }), ErrCredMissingUsername},

		{"salt missing", with(func(m map[string]any) { delete(m, "salt") }), ErrCredMissingSalt},
		{"salt not base64", with(func(m map[string]any) { m["salt"] = "!!!" }), ErrCredInvalidSalt},
		{"salt too short", with(func(m map[string]any) { m["salt"] = b64(15) }), ErrSCRAMSaltTooShort},

		{"time missing", with(func(m map[string]any) { delete(m, "argon_time") }), ErrCredMissingTime},
		{"time zero", with(func(m map[string]any) { m["argon_time"] = uint32(0) }), ErrSCRAMZeroParams},

		{"memory missing", with(func(m map[string]any) { delete(m, "argon_memory") }), ErrCredMissingMemory},
		{"memory zero", with(func(m map[string]any) { m["argon_memory"] = uint32(0) }), ErrSCRAMZeroParams},

		{"threads missing", with(func(m map[string]any) { delete(m, "argon_threads") }), ErrCredMissingThreads},
		{"threads zero", with(func(m map[string]any) { m["argon_threads"] = uint8(0) }), ErrSCRAMZeroParams},

		{"stored key missing", with(func(m map[string]any) { delete(m, "stored_key") }), ErrCredMissingStoredKey},
		{"stored key not base64", with(func(m map[string]any) { m["stored_key"] = "!!!" }), ErrCredInvalidStoredKey},
		{"stored key short", with(func(m map[string]any) { m["stored_key"] = b64(sha256.Size - 1) }), ErrCredInvalidStoredKey},

		{"server key missing", with(func(m map[string]any) { delete(m, "server_key") }), ErrCredMissingServerKey},
		{"server key not base64", with(func(m map[string]any) { m["server_key"] = "!!!" }), ErrCredInvalidServerKey},
		{"server key short", with(func(m map[string]any) { m["server_key"] = b64(sha256.Size - 1) }), ErrCredInvalidServerKey},

		{"stored key long", with(func(m map[string]any) { m["stored_key"] = b64(sha256.Size + 1) }), ErrCredInvalidStoredKey},
		{"server key long", with(func(m map[string]any) { m["server_key"] = b64(sha256.Size + 1) }), ErrCredInvalidServerKey},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ImportCredential(tc.data)
			errIs(t, err, tc.want, tc.name)
			if got != nil {
				t.Fatalf("%s: credential returned alongside error", tc.name)
			}
		})
	}
}

func TestScramConcurrentSameUser(t *testing.T) {
	s, user, pw, _ := setupScram(t)

	const n = 12
	errs := make(chan error, n)
	var wg sync.WaitGroup
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- runHandshake(s, newTestScramClient(user, pw))
		}()
	}
	wg.Wait()
	close(errs)

	for err := range errs {
		if err != nil {
			t.Errorf("concurrent handshake: %v", err)
		}
	}
	eq(t, handshakeCount(s), 0, "handshakes leaked")
}

func TestScramConcurrentMixedTraffic(t *testing.T) {
	s := newTestServer(t)
	creds := make([]*Credential, 4)
	for i := range creds {
		creds[i] = testCredential(t, fmt.Sprintf("user-%d", i), "SecurePassword123")
	}

	var wg sync.WaitGroup
	wg.Go(func() { s.HandshakeUser("n") }) // beside every write of the handshakes
	for _, cred := range creds {
		wg.Add(1)
		go func() {
			defer wg.Done()
			noErr(t, s.AddCredential(cred), "AddCredential")
		}()
	}
	for i := range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			// registration races against lookup; both paths take s.mu
			_, _ = s.ProcessClientFirstMessage(fmt.Sprintf("user-%d", i%4), fmt.Sprintf("n-%d", i))
			_, _ = s.ProcessClientFirstMessage(fmt.Sprintf("ghost-%d", i), fmt.Sprintf("g-%d", i))
		}()
	}
	wg.Wait()
}

func FuzzImportCredential(f *testing.F) {
	cred, err := DeriveCredential("u", "SecurePassword123", make([]byte, 16),
		testArgonTime, testArgonMemory, testArgonThreads)
	if err != nil {
		f.Fatal(err)
	}
	seed, err := json.Marshal(cred.Export())
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seed)
	f.Add([]byte(`{}`))
	f.Add([]byte(`{"username":"u","salt":"","argon_time":1e309}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		var m map[string]any
		if err := json.Unmarshal(data, &m); err != nil || m == nil {
			return
		}
		got, err := ImportCredential(m)
		if err != nil {
			if got != nil {
				t.Fatal("credential returned alongside error")
			}
			return
		}
		if len(got.Salt) < 16 {
			t.Fatalf("accepted salt of %d bytes", len(got.Salt))
		}
		if len(got.StoredKey) != sha256.Size || len(got.ServerKey) != sha256.Size {
			t.Fatalf("accepted keys of %d/%d bytes", len(got.StoredKey), len(got.ServerKey))
		}
		if got.ArgonTime == 0 || got.ArgonMemory == 0 || got.ArgonThreads == 0 {
			t.Fatalf("accepted zero parameters: %+v", got)
		}
		if len(m) != len(got.Export()) {
			t.Fatalf("accepted a map of %d keys", len(m))
		}
	})
}

// keyedClient is a test client of cache's, deriving on k where it must
func keyedClient(username, password string, cache *KeyCache, k *KDF) *ScramClient {
	return NewScramClient(username, password, WithMinArgonCost(testArgonTime, testArgonMemory), WithKeyCache(cache), WithKDF(k))
}

// A login again at a server the cache's password was proved to derives nothing:
// a KDF that ran no derivation has no memory left idle
func TestAClientGivenKeptKeysDerivesNothing(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	cache, k := NewKeyCache(2), NewKDF(1)
	noErr(t, runHandshake(s, keyedClient(user, pw, cache, nil)), "the first login")
	noErr(t, runHandshake(s, keyedClient(user, pw, cache, k)), "the login again")
	eq(t, len(k.idle), 0, "derivations of the login again")
	eq(t, len(cache.kept), 1, "servers whose keys are kept after it")
}

// Keys are kept by a server's proof alone and tried once: an exchange that
// derived or took them and did not end in that proof leaves none, zeroed
func TestKeysAreKeptOnlyByAServersProof(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	cache := NewKeyCache(2)
	unproved := func() {
		c := keyedClient(user, pw, cache, nil)
		first, err := c.StartAuthentication()
		noErr(t, err, "StartAuthentication")
		challenge, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
		noErr(t, err, "ProcessClientFirstMessage")
		_, err = c.ProcessServerFirstMessage(challenge)
		noErr(t, err, "ProcessServerFirstMessage")
		final := ServerFinalMessage{ServerSignature: base64.StdEncoding.EncodeToString(make([]byte, sha256.Size))}
		errIs(t, c.VerifyServerFinalMessage(final), ErrSCRAMServerAuthFailed, "a final of another server's")
	}
	unproved()
	eq(t, len(cache.kept), 0, "keys kept of an exchange that derived them")
	noErr(t, runHandshake(s, keyedClient(user, pw, cache, nil)), "a login")
	eq(t, len(cache.kept), 1, "keys kept of a login")
	taken := cache.kept[0]
	unproved()
	eq(t, len(cache.kept), 0, "keys kept of an exchange that took them")
	eqBytes(t, append(taken.clientKey, taken.serverKey...), make([]byte, 2*sha256.Size), "the keys it took")
}

// Kept keys answer the name, the salt and the cost they were derived at, each
// lane counted, and no other challenge
func TestKeptKeysAnswerTheirOwnChallengeAlone(t *testing.T) {
	salt, cost := []byte("0123456789abcdef"), Cost{Time: 2, Memory: 64, Threads: 2}
	cache := NewKeyCache(1)
	cache.keep(&derivedKeys{username: "u", salt: salt, cost: cost})
	for _, other := range []struct {
		name, user string
		salt       []byte
		cost       Cost
	}{
		{"another name", "v", salt, cost},
		{"another salt", "u", []byte("0123456789abcdeg"), cost},
		{"fewer passes", "u", salt, Cost{Time: 1, Memory: 64, Threads: 2}},
		{"less memory", "u", salt, Cost{Time: 2, Memory: 32, Threads: 2}},
		{"fewer lanes", "u", salt, Cost{Time: 2, Memory: 64, Threads: 1}},
	} {
		isTrue(t, cache.take(other.user, other.salt, other.cost) == nil, other.name)
	}
	isTrue(t, cache.take("u", salt, cost) != nil, "their own challenge")
}

// A full cache gives up the keys longest unused, and keys for a challenge it
// holds take that challenge's place: what it gives up is zeroed, as by Clear
func TestAKeyCacheKeepsItsBoundOfServers(t *testing.T) {
	keys := func(salt byte) *derivedKeys {
		return &derivedKeys{username: "u", salt: []byte{salt}, clientKey: []byte{1}, serverKey: []byte{1}}
	}
	zeroed := func(d *derivedKeys) bool { return d.clientKey[0] == 0 && d.serverKey[0] == 0 }
	cache := NewKeyCache(2)
	a, b, c, again := keys(1), keys(2), keys(3), keys(3)
	cache.keep(a)
	cache.keep(b)
	cache.keep(cache.take("u", a.salt, a.cost)) // used, so b is the longest unused
	cache.keep(c)
	isTrue(t, slices.Equal(cache.kept, []*derivedKeys{a, c}) && zeroed(b), "the longest unused gave way")
	cache.keep(again)
	isTrue(t, slices.Equal(cache.kept, []*derivedKeys{a, again}) && zeroed(c), "keys took their challenge's place")
	cache.Clear()
	isTrue(t, len(cache.kept) == 0 && zeroed(a) && zeroed(again), "a cleared cache holds no key")
}

// A cache without a bound asked for is a mistake in the program, refused where
// it is made
func TestAKeyCacheNeedsABound(t *testing.T) {
	defer func() { isTrue(t, recover() != nil, "NewKeyCache(0) panics") }()
	NewKeyCache(0)
}

// BenchmarkScramLoginAgain is a client's whole login at the default cost, the
// server's steps with it: deriving, and with the keys a cache kept
func BenchmarkScramLoginAgain(b *testing.B) {
	const user, pw = "bench", "SecurePassword123"
	cred, err := NewCredential(user, pw)
	if err != nil {
		b.Fatal(err)
	}
	s := NewScramServer()
	defer s.Stop()
	if err := s.AddCredential(cred); err != nil {
		b.Fatal(err)
	}
	for name, cache := range map[string]*KeyCache{"derived": nil, "kept": NewKeyCache(1)} {
		b.Run(name, func(b *testing.B) {
			login := func() {
				if err := runHandshake(s, NewScramClient(user, pw, WithKeyCache(cache))); err != nil {
					b.Fatal(err)
				}
			}
			login()
			b.ReportAllocs()
			for b.Loop() {
				login()
			}
		})
	}
}

func BenchmarkScramHandshake(b *testing.B) {
	const user, pw = "bench", "SecurePassword123"
	cred, err := DeriveCredential(user, pw, make([]byte, 16), testArgonTime, testArgonMemory, testArgonThreads)
	if err != nil {
		b.Fatal(err)
	}
	s := NewScramServer()
	defer s.Stop()
	if err := s.AddCredential(cred); err != nil {
		b.Fatal(err)
	}

	for b.Loop() {
		c := newTestScramClient(user, pw)
		first, err := c.StartAuthentication()
		if err != nil {
			b.Fatal(err)
		}
		serverFirst, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
		if err != nil {
			b.Fatal(err)
		}
		final, err := c.ProcessServerFirstMessage(serverFirst)
		if err != nil {
			b.Fatal(err)
		}
		if _, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof); err != nil {
			b.Fatal(err)
		}
	}
}

func TestScramAbandonFreesTheHandshake(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	final := startHandshake(t, s, user, pw)
	eq(t, handshakeCount(s), 1, "pending before abandon")
	s.Abandon(final.FullNonce)
	eq(t, handshakeCount(s), 0, "abandon frees the handshake")
	_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "an abandoned proof is refused")
	s.Abandon("never-issued")
	eq(t, handshakeCount(s), 0, "an unknown nonce is a no-op")

	// A handshake under verification stays for its verifier.
	final = startHandshake(t, s, user, pw)
	s.mu.RLock()
	state := s.handshakes[final.FullNonce]
	s.mu.RUnlock()
	state.verifying.Store(1)
	s.Abandon(final.FullNonce)
	eq(t, handshakeCount(s), 1, "a verifying handshake is kept")
	state.verifying.Store(0)
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	noErr(t, err, "the kept handshake completes")
}
