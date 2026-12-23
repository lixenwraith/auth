package auth

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A cost outside the bounds is refused before the KDF by Validate and by every
// entry, the PHC and the SCRAM ones each under their own sentinels, and all in
// the words that name the field
func TestArgonExecutionBounds(t *testing.T) {
	for _, tc := range []struct {
		memory, time uint32
		threads      uint8
		want         error
		field        string
	}{
		{1, 1, 1, ErrArgonInvalidParams, "memory"},
		{MaxVerifyArgonMemory + 1, 1, 1, ErrPHCCostTooHigh, "memory"},
		{testArgonMemory, MaxVerifyArgonTime + 1, 1, ErrPHCCostTooHigh, "time"},
		{testArgonMemory, 1, MaxVerifyArgonThreads + 1, ErrPHCCostTooHigh, "threads"},
		{MaxVerifyArgonMemory, MaxVerifyArgonTime, 1, ErrPHCCostTooHigh, "memory*time"},
		{math.MaxUint32, math.MaxUint32, math.MaxUint8, ErrPHCCostTooHigh, "memory"},
	} {
		named := func(err error, ctx string) {
			t.Helper()
			isTrue(t, strings.Contains(err.Error(), ": "+tc.field), ctx+" names "+tc.field+": "+err.Error())
		}
		err := Cost{Time: tc.time, Memory: tc.memory, Threads: tc.threads}.Validate()
		errIs(t, err, tc.want, "validate bounds")
		named(err, "validate")
		_, err = HashPassword("password123", WithMemory(tc.memory), WithTime(tc.time), WithThreads(tc.threads))
		errIs(t, err, tc.want, "hash bounds")
		named(err, "hash")
		_, err = DeriveCredential("u", "password123", make([]byte, 16), tc.time, tc.memory, tc.threads)
		if tc.want == ErrArgonInvalidParams {
			errIs(t, err, ErrSCRAMZeroParams, "derive invalid")
		} else {
			errIs(t, err, ErrSCRAMParamsTooLarge, "derive bounds")
		}
		named(err, "derive")
	}
	_, err := DeriveCredential("u", "password123", make([]byte, MaxArgonSaltLen+1), 1, 8, 1)
	errIs(t, err, ErrSCRAMSaltTooLong, "derive salt bound")
}

func TestNewCredentialAndOwnership(t *testing.T) {
	cred, err := NewCredential("u", "password123", cheapArgon...)
	noErr(t, err, "new")
	noErr(t, cred.Validate(), "validate")
	s := newTestServer(t)
	noErr(t, s.AddCredential(cred), "add")
	// Mutation after registration cannot change the server's credential.
	clear(cred.Salt)
	clear(cred.StoredKey)
	clear(cred.ServerKey)
	cred.Username = "changed"
	noErr(t, runHandshake(s, newTestScramClient("u", "password123")), "owned credential")

	salt := bytes.Repeat([]byte{1}, 16)
	derived, err := DeriveCredential("u", "password123", salt, 1, testArgonMemory, 1)
	noErr(t, err, "derive")
	clear(salt)
	if bytes.Equal(derived.Salt, salt) {
		t.Fatal("derived credential aliases salt")
	}
	_, err = NewCredential("u", "short", cheapArgon...)
	errIs(t, err, ErrWeakPassword, "new credential password policy")
}

// A cost field is read from whatever number a decoder made of it: any integer
// kind, an integral float, a json.Number. A whole number the field cannot hold
// is out of range; a fraction, an infinity or no number is of the wrong type.
func TestCredentialImportNumericTypes(t *testing.T) {
	cred, err := NewCredential("u", "password123", cheapArgon...)
	noErr(t, err, "new")
	imported := func(field string, value any) error {
		m := cred.Export()
		m[field] = value
		_, err := ImportCredential(m)
		return err
	}
	kinds := func(n int) []any {
		return []any{n, int8(n), int16(n), int32(n), int64(n), uint(n), uint8(n), uint16(n), uint32(n), uint64(n),
			float32(n), float64(n), json.Number(strconv.Itoa(n))}
	}
	for field, n := range map[string]int{"argon_time": 1, "argon_memory": 8, "argon_threads": 1} {
		for _, value := range kinds(n) {
			noErr(t, imported(field, value), fmt.Sprintf("%s as %T", field, value))
		}
	}
	fields := []string{"argon_time", "argon_memory", "argon_threads"}
	for _, out := range []any{-1, int8(-1), int64(-1), float64(-1), float64(math.MaxUint32 + 1), 1e300, uint64(math.MaxUint64),
		json.Number("-1"), json.Number("99999999999999999999")} {
		for _, field := range fields {
			errIs(t, imported(field, out), ErrCredOutOfRange, fmt.Sprintf("%s as %T(%v)", field, out, out))
		}
	}
	for _, out := range []any{256, float64(256), json.Number("256")} {
		errIs(t, imported("argon_threads", out), ErrCredOutOfRange, fmt.Sprintf("threads as %T(%v)", out, out))
	}
	for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1), 3.5, json.Number("1.5"), json.Number(""), "3", true, nil} {
		for _, field := range fields {
			errIs(t, imported(field, bad), ErrCredInvalidType, fmt.Sprintf("%s as %T(%v)", field, bad, bad))
		}
	}
	for _, field := range []string{"salt", "stored_key", "server_key"} {
		m := cred.Export()
		m[field] = strings.Repeat("A", 10000)
		_, err := ImportCredential(m)
		hasErr(t, err, "oversized encoded field")
	}
}

func TestScramRegistrationRevocationAndStop(t *testing.T) {
	s, user, pw, cred := setupScram(t)
	errIs(t, s.AddCredential(nil), ErrInvalidCredentials, "nil credential")
	bad := *cred
	bad.StoredKey = nil
	errIs(t, s.AddCredential(&bad), ErrCredInvalidStoredKey, "missing stored key")
	bad = *cred
	bad.ArgonTime++
	errIs(t, s.AddCredential(&bad), ErrSCRAMCredentialProfile, "mixed profile")
	final := startHandshake(t, s, user, pw)
	noErr(t, s.AddCredential(cred), "replace")
	_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "replacement invalidates pending proof")
	final = startHandshake(t, s, user, pw)
	s.RemoveCredential(user)
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMInvalidNonce, "removal invalidates pending proof")
	errIs(t, runHandshake(s, newTestScramClient(user, pw)), ErrInvalidCredentials, "removed user")
	noErr(t, s.AddCredential(cred), "restore")
	final = startHandshake(t, s, user, pw)
	s.Stop()
	eq(t, handshakeCount(s), 0, "stop discards pending work")
	_, err = s.ProcessClientFirstMessage(user, "nonce")
	errIs(t, err, ErrSCRAMStopped, "first after stop")
	_, err = s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
	errIs(t, err, ErrSCRAMStopped, "final after stop")
	errIs(t, s.AddCredential(cred), ErrSCRAMStopped, "register after stop")
}

// A proof fails that was right when it was claimed if its credential is gone or
// another by the time it has checked: the server reads its credentials again
func TestScramARevocationDuringTheProofWins(t *testing.T) {
	s, user, pw, cred := setupScram(t)
	for name, revoke := range map[string]func(){
		"removed":  func() { delete(s.credentials, user) },
		"replaced": func() { again := *s.credentials[user]; s.credentials[user] = &again },
	} {
		noErr(t, s.AddCredential(cred), "AddCredential")
		final := startHandshake(t, s, user, pw)
		s.mu.Lock()
		revoke() // the table alone: a claimed handshake is out of a revocation's reach
		s.mu.Unlock()
		_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
		errIs(t, err, ErrInvalidCredentials, name)
	}
}

// A handshake is dropped once: its verifier ends one that a revocation dropped
// while its proof was checked, when its neighbors may be gone or others
func TestScramAHandshakeIsDroppedOnce(t *testing.T) {
	s := newTestServer(t)
	hello := func(nonce string) *handshake {
		msg, err := s.ProcessClientFirstMessage("u", nonce)
		noErr(t, err, "hello")
		s.mu.Lock()
		defer s.mu.Unlock()
		return s.handshakes[msg.FullNonce]
	}
	hello("a")
	revoked, after := hello("b"), hello("c")
	hello("d")
	s.mu.Lock()
	s.dropLocked(revoked)
	s.dropLocked(after)
	s.dropLocked(revoked)
	s.mu.Unlock()
	eq(t, handshakeCount(s), 2, "handshakes left by a second drop")
}

// A hello makes the decoy salt for a known name too, or its time would tell
func TestScramAKnownNameCostsItsDecoy(t *testing.T) {
	s, user, _, _ := setupScram(t)
	_, err := s.ProcessClientFirstMessage(user, "n")
	noErr(t, err, "hello")
	isTrue(t, strings.Contains(string(s.decoyIn), "|"+user+"|"), "the decoy of a known name was made")
}

func TestScramStableDecoyKey(t *testing.T) {
	key := bytes.Repeat([]byte{1}, 32)
	a, err := NewScramServerWithDecoyKey(key)
	noErr(t, err, "server a")
	defer a.Stop()
	b, err := NewScramServerWithDecoyKey(key)
	noErr(t, err, "server b")
	defer b.Stop()
	clear(key)
	first, err := a.ProcessClientFirstMessage("unknown", "a")
	noErr(t, err, "first a")
	second, err := b.ProcessClientFirstMessage("unknown", "b")
	noErr(t, err, "first b")
	eq(t, first.Salt, second.Salt, "stable salt across instances")
	_, err = NewScramServerWithDecoyKey(make([]byte, 31))
	errIs(t, err, ErrSCRAMDecoyKey, "short key")
}

func TestScramInputBounds(t *testing.T) {
	s := newTestServer(t)
	for _, user := range []string{"", "a,b", "a=b", "a\x00b", string([]byte{0xff}), strings.Repeat("a", MaxUsernameLen+1)} {
		_, err := s.ProcessClientFirstMessage(user, "n")
		errIs(t, err, ErrSCRAMInvalidUsername, "username")
		_, err = newTestScramClient(user, "password123").StartAuthentication()
		errIs(t, err, ErrSCRAMInvalidUsername, "client username")
	}
	for _, nonce := range []string{"", "a,b", "a\nb", "a b", strings.Repeat("x", MaxClientNonceLen+1)} {
		_, err := s.ProcessClientFirstMessage("u", nonce)
		errIs(t, err, ErrSCRAMInvalidNonce, "nonce")
	}
	eq(t, handshakeCount(s), 0, "invalid input creates no state")
	c := newTestScramClient("u", "password123")
	first, err := c.StartAuthentication()
	noErr(t, err, "start")
	challenge, err := s.ProcessClientFirstMessage(first.Username, first.ClientNonce)
	noErr(t, err, "challenge")
	c.Password = strings.Repeat("x", MaxPasswordLen+1)
	_, err = c.ProcessServerFirstMessage(challenge)
	errIs(t, err, ErrPasswordTooLong, "mutable password rechecked")
}

func TestScramConcurrentProofConsumedOnce(t *testing.T) {
	s, user, pw, _ := setupScram(t)
	final := startHandshake(t, s, user, pw)
	var successes atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for range 64 {
		wg.Go(func() {
			<-start
			_, err := s.ProcessClientFinalMessage(final.FullNonce, final.ClientProof)
			if err == nil {
				successes.Add(1)
			} else if !errors.Is(err, ErrSCRAMVerifyInProgress) && !errors.Is(err, ErrSCRAMInvalidNonce) {
				t.Errorf("unexpected error: %v", err)
			}
		})
	}
	close(start)
	wg.Wait()
	eq(t, successes.Load(), int32(1), "only one proof may succeed")
	eq(t, handshakeCount(s), 0, "consumed proof")
}

func BenchmarkCredentialProvisioning(b *testing.B) {
	b.Run("direct", func(b *testing.B) {
		for b.Loop() {
			if _, err := NewCredential("u", "password123", cheapArgon...); err != nil {
				b.Fatal(err)
			}
		}
	})
	b.Run("via_phc", func(b *testing.B) {
		for b.Loop() {
			hash, err := HashPassword("password123", cheapArgon...)
			if err != nil {
				b.Fatal(err)
			}
			if _, err := MigrateFromPHC("u", "password123", hash); err != nil {
				b.Fatal(err)
			}
		}
	})
}

func TestScramClientRejectsKDFDowngrade(t *testing.T) {
	c := NewScramClient("u", "password123")
	first, err := c.StartAuthentication()
	noErr(t, err, "start")
	msg := ServerFirstMessage{
		FullNonce: first.ClientNonce + "server", Salt: "AAAAAAAAAAAAAAAAAAAAAA==",
		ArgonTime: 1, ArgonMemory: 8, ArgonThreads: 1,
	}
	_, err = c.ProcessServerFirstMessage(msg)
	errIs(t, err, ErrSCRAMParamsTooSmall, "hostile KDF downgrade")
	for _, option := range []ScramClientOption{WithMinArgonCost(0, 8), WithMinArgonCost(1, 0), WithMinArgonCost(1, MaxVerifyArgonMemory+1)} {
		_, err := NewScramClient("u", "password123", option).StartAuthentication()
		hasErr(t, err, "invalid client policy")
	}
}

// challengedAt answers a well-formed challenge of cost: nil once the client
// has derived its proof, the client's refusal before any derivation
func challengedAt(t *testing.T, c *ScramClient, cost Cost) error {
	t.Helper()
	first, err := c.StartAuthentication()
	noErr(t, err, "start")
	_, err = c.ProcessServerFirstMessage(ServerFirstMessage{
		FullNonce: first.ClientNonce + "server", Salt: "AAAAAAAAAAAAAAAAAAAAAA==",
		ArgonTime: cost.Time, ArgonMemory: cost.Memory, ArgonThreads: cost.Threads,
	})
	return err
}

// A challenge past the client's ceiling is refused before any derivation, and
// the ceiling is twice the floor unless one is given: a hostile server spends
// no more than that on a login it is shown, never the package's whole budget
func TestScramClientCeilingIsTwiceItsFloorUnlessGiven(t *testing.T) {
	floor, given := WithMinArgonCost(1, 8), WithMaxArgonCost(2, 64)
	for _, tc := range []struct {
		name string
		opts []ScramClientOption
		cost Cost
		ok   bool
	}{
		{"twice the floor", []ScramClientOption{floor}, Cost{2, 16, 1}, true},
		{"a pass past twice the floor", []ScramClientOption{floor}, Cost{3, 16, 1}, false},
		{"a KiB past twice the floor", []ScramClientOption{floor}, Cost{2, 17, 1}, false},
		{"the ceiling given", []ScramClientOption{floor, given}, Cost{2, 64, 1}, true},
		{"a pass past the ceiling given", []ScramClientOption{floor, given}, Cost{3, 64, 1}, false},
		{"a KiB past the ceiling given", []ScramClientOption{floor, given}, Cost{2, 65, 1}, false},
		{"seven passes at the default floor", nil, Cost{2*DefaultArgonTime + 1, DefaultArgonMemory, 1}, false},
		{"129 MiB at the default floor", nil, Cost{DefaultArgonTime, 2*DefaultArgonMemory + 1024, 1}, false},
	} {
		err := challengedAt(t, NewScramClient("u", "password123", tc.opts...), tc.cost)
		if tc.ok {
			noErr(t, err, tc.name)
		} else {
			errIs(t, err, ErrSCRAMParamsTooLarge, tc.name)
		}
	}
	for name, opts := range map[string][]ScramClientOption{
		"a ceiling under the floor": {WithMinArgonCost(3, 64), WithMaxArgonCost(2, 64)},
		"a ceiling of zero":         {floor, WithMaxArgonCost(0, 0)},
	} {
		_, err := NewScramClient("u", "password123", opts...).StartAuthentication()
		errIs(t, err, ErrSCRAMParamsTooLarge, name)
	}
}

// A client bounds a challenge's lanes, at the package's limit unless it sets
// its own: a host that runs one lane refuses a challenge that asks for more
func TestScramClientBoundsAChallengesLanes(t *testing.T) {
	floor := WithMinArgonCost(1, 8)
	noErr(t, challengedAt(t, NewScramClient("u", "password123", floor), Cost{1, 16, 2}), "two lanes by default")
	oneLane := NewScramClient("u", "password123", floor, WithMaxArgonThreads(1))
	errIs(t, challengedAt(t, oneLane, Cost{1, 16, 2}), ErrSCRAMParamsTooLarge, "two lanes at a ceiling of one")
	noErr(t, challengedAt(t, oneLane, Cost{1, 16, 1}), "one lane at a ceiling of one")
	_, err := NewScramClient("u", "password123", floor, WithMaxArgonThreads(0)).StartAuthentication()
	errIs(t, err, ErrSCRAMParamsTooLarge, "a ceiling of no lanes")
}

// A client's derivation is run by the KDF it is given, and nil gives it none
func TestScramClientDerivesOnItsKDF(t *testing.T) {
	k := NewKDF(1)
	c := NewScramClient("u", "password123", WithMinArgonCost(1, 8), WithKDF(k), WithKDF(nil))
	noErr(t, challengedAt(t, c, Cost{1, 8, 1}), "a challenge")
	eq(t, len(k.idle), 1, "the derivations of the KDF given")
}

// A login's derivation is the client's alone: at the default cost, 64 MiB, the
// server's two steps allocate a few KiB, so logins at once cost it no more
func TestALoginCostsTheServerNoDerivation(t *testing.T) {
	s := newTestServer(t)
	noErr(t, s.AddCredential(&Credential{
		Username: "u", Salt: make([]byte, DefaultArgonSaltLen),
		ArgonTime: DefaultArgonTime, ArgonMemory: DefaultArgonMemory, ArgonThreads: DefaultArgonThreads,
		StoredKey: make([]byte, 32), ServerKey: make([]byte, 32),
	}), "AddCredential")
	proof := base64.StdEncoding.EncodeToString(make([]byte, 32))
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	const logins = 100
	for range logins {
		challenge, err := s.ProcessClientFirstMessage("u", "nonce")
		noErr(t, err, "hello")
		_, err = s.ProcessClientFinalMessage(challenge.FullNonce, proof)
		errIs(t, err, ErrInvalidCredentials, "proof")
	}
	runtime.ReadMemStats(&after)
	if each := (after.TotalAlloc - before.TotalAlloc) / logins; each > 8<<10 {
		t.Fatalf("a login allocates %d bytes on the server", each)
	}
}

// A hello reads the front of the handshake order and no further: the oldest
// is there, so a full table costs it no scan. A handshake aged out of its
// place, behind a live one, is therefore left for the front to reach.
func TestAHelloReadsTheFrontOfTheOrderAlone(t *testing.T) {
	s := newTestServer(t)
	for i := range 3 {
		_, err := s.ProcessClientFirstMessage("u", "n"+strconv.Itoa(i))
		noErr(t, err, "hello")
	}
	s.mu.Lock()
	s.order.prev.createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
	s.mu.Unlock()
	_, err := s.ProcessClientFirstMessage("u", "n3")
	noErr(t, err, "hello")
	eq(t, handshakeCount(s), 4, "handshakes after a hello that met a live front")
}
