package auth

import (
	"bytes"
	"encoding/json"
	"errors"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestArgonExecutionBounds(t *testing.T) {
	for _, tc := range []struct {
		memory, time uint32
		threads      uint8
		want         error
	}{
		{1, 1, 1, ErrArgonInvalidParams},
		{MaxVerifyArgonMemory + 1, 1, 1, ErrPHCCostTooHigh},
		{testArgonMemory, MaxVerifyArgonTime + 1, 1, ErrPHCCostTooHigh},
		{testArgonMemory, 1, MaxVerifyArgonThreads + 1, ErrPHCCostTooHigh},
		{MaxVerifyArgonMemory, MaxVerifyArgonTime, 1, ErrPHCCostTooHigh},
		{math.MaxUint32, math.MaxUint32, math.MaxUint8, ErrPHCCostTooHigh},
	} {
		_, err := HashPassword("password123", WithMemory(tc.memory), WithTime(tc.time), WithThreads(tc.threads))
		errIs(t, err, tc.want, "hash bounds")
		_, err = DeriveCredential("u", "password123", make([]byte, 16), tc.time, tc.memory, tc.threads)
		if tc.want == ErrArgonInvalidParams {
			errIs(t, err, ErrSCRAMZeroParams, "derive invalid")
		} else {
			errIs(t, err, ErrSCRAMParamsTooLarge, "derive bounds")
		}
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

func TestCredentialImportNumericTypes(t *testing.T) {
	cred, err := NewCredential("u", "password123", cheapArgon...)
	noErr(t, err, "new")
	for _, values := range [][3]any{
		{int64(1), int64(testArgonMemory), int64(1)},
		{uint64(1), uint64(testArgonMemory), uint64(1)},
		{json.Number("1"), json.Number("8192"), json.Number("1")},
	} {
		m := cred.Export()
		m["argon_time"], m["argon_memory"], m["argon_threads"] = values[0], values[1], values[2]
		_, err := ImportCredential(m)
		noErr(t, err, "import numeric types")
	}
	for _, bad := range []any{math.NaN(), math.Inf(1), math.Inf(-1), json.Number("1.5"), uint64(math.MaxUint64), int64(-1)} {
		for _, field := range []string{"argon_time", "argon_memory", "argon_threads"} {
			m := cred.Export()
			m[field] = bad
			_, err := ImportCredential(m)
			errIs(t, err, ErrCredInvalidType, "invalid number")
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

// A challenge past the client's ceiling is refused before any derivation: a
// hostile server otherwise spends the package's whole budget on every login
func TestScramClientRefusesACostPastItsCeiling(t *testing.T) {
	c := NewScramClient("u", "password123", WithMinArgonCost(1, 8), WithMaxArgonCost(2, 64))
	for _, cost := range [][2]uint32{{3, 64}, {2, 65}} {
		first, err := c.StartAuthentication()
		noErr(t, err, "start")
		_, err = c.ProcessServerFirstMessage(ServerFirstMessage{
			FullNonce: first.ClientNonce + "server", Salt: "AAAAAAAAAAAAAAAAAAAAAA==",
			ArgonTime: cost[0], ArgonMemory: cost[1], ArgonThreads: 1,
		})
		errIs(t, err, ErrSCRAMParamsTooLarge, "a cost past the ceiling")
	}
	_, err := NewScramClient("u", "password123", WithMinArgonCost(3, 64), WithMaxArgonCost(2, 64)).StartAuthentication()
	errIs(t, err, ErrSCRAMParamsTooLarge, "a ceiling under the floor")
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
	s.order.Back().Value.(*handshake).createdAt = time.Now().Add(-2 * ScramHandshakeTimeout)
	s.mu.Unlock()
	_, err := s.ProcessClientFirstMessage("u", "n3")
	noErr(t, err, "hello")
	eq(t, handshakeCount(s), 4, "handshakes after a hello that met a live front")
}
