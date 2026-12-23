package login

import (
	"errors"
	"io"
	"net/netip"
	"slices"
	"testing"
	"testing/synctest"
	"time"

	"github.com/lixenwraith/auth"
	"github.com/lixenwraith/auth/limit"
)

const user, password = "alice", "a-long-password"

var (
	here  = limit.Addr(netip.MustParseAddr("192.0.2.1"))
	there = limit.Addr(netip.MustParseAddr("192.0.2.2"))

	credential = func() *auth.Credential {
		cred, err := auth.NewCredential(user, password, auth.WithMemory(8), auth.WithTime(1), auth.WithThreads(1))
		if err != nil {
			panic(err)
		}
		return cred
	}()
)

// run gives f a server of one user under limits, in a time that f steps
func run(t *testing.T, limits limit.Limits, f func(*testing.T, *Server, *auth.ScramServer), opts ...auth.ScramServerOption) {
	synctest.Test(t, func(t *testing.T) {
		scram := auth.NewScramServer(opts...)
		defer scram.Stop()
		if err := scram.AddCredential(credential); err != nil {
			t.Fatal(err)
		}
		f(t, &Server{Scram: func() *auth.ScramServer { return scram }, Limit: limit.New(limits)}, scram)
	})
}

// slow refills in more time than a test takes: what is spent stays spent
func slow(burst float64, slots int) limit.Limits {
	return limit.Limits{Burst: burst, Rate: 1e-6, Slots: slots}
}

// begin has a client of name and pw answer the challenge its hello is given
func begin(t *testing.T, s *Server, k limit.Key, name, pw string) (*auth.ScramClient, auth.ClientFinalRequest) {
	t.Helper()
	c := auth.NewScramClient(name, pw, auth.WithMinArgonCost(1, 8))
	first, err := c.StartAuthentication()
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := s.Begin(k, first)
	if err != nil {
		t.Fatalf("hello: %v", err)
	}
	proof, err := c.ProcessServerFirstMessage(challenge)
	if err != nil {
		t.Fatal(err)
	}
	return c, proof
}

// left counts the attempts k has, spending them
func left(s *Server, k limit.Key) (n int) {
	for s.Limit.Take(k) {
		s.Limit.Release(k)
		n++
	}
	return n
}

// slots counts the slots k has free, and leaves them so
func slots(s *Server, k limit.Key) (n int) {
	for s.Limit.Take(k) {
		n++
	}
	for range n {
		s.Limit.Release(k)
		s.Limit.Refund(k)
	}
	return n
}

// A login names its user and proves the server, for one attempt that stays spent
// until the caller refunds it
func TestALoginCostsAnAttemptUntilItsRefund(t *testing.T) {
	run(t, slow(5, 4), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		c, proof := begin(t, s, here, user, password)
		final, err := s.Finish(here, proof)
		if err != nil || final.Username != user || c.VerifyServerFinalMessage(final) != nil {
			t.Fatalf("login: %+v, %v", final, err)
		}
		if n := slots(s, here); n != 4 {
			t.Fatalf("%d slots free after a login, of 4", n)
		}
		s.Refund(here)
		if n := left(s, here); n != 5 {
			t.Fatalf("%d attempts left after a refunded login, of 5", n)
		}
		s.Refund(here)
		_, proof = begin(t, s, here, user, password)
		if _, err := s.Finish(here, proof); err != nil {
			t.Fatal(err)
		}
		if n := left(s, here); n != 0 {
			t.Fatalf("a login that nobody refunded left %d attempts", n)
		}
	})
}

// Every refused proof is one ErrFailed to a client, whose cause is for the log;
// an unknown name is challenged and refused as a wrong password is
func TestEveryRefusedProofReadsAlike(t *testing.T) {
	run(t, slow(100, 100), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		_, wrong := begin(t, s, here, user, "another-password")
		_, unknown := begin(t, s, here, "nobody", password)
		_, bound := begin(t, s, here, user, password)
		_, malformed := begin(t, s, here, user, password)
		malformed.ClientProof = "?"
		_, late := begin(t, s, here, user, password)
		for name, refused := range map[string]struct {
			proof auth.ClientFinalRequest
			opts  []auth.ExchangeOption
			cause error
		}{
			"a wrong password":      {wrong, nil, auth.ErrInvalidCredentials},
			"an unknown name":       {unknown, nil, auth.ErrInvalidCredentials},
			"another binding":       {bound, []auth.ExchangeOption{auth.WithChannelBinding([]byte("x"))}, auth.ErrInvalidCredentials},
			"a malformed proof":     {malformed, nil, auth.ErrSCRAMInvalidProof},
			"a stray proof":         {auth.ClientFinalRequest{FullNonce: "stray", ClientProof: "AAAA"}, nil, auth.ErrSCRAMInvalidNonce},
			"an empty proof":        {auth.ClientFinalRequest{}, nil, auth.ErrSCRAMInvalidNonce},
			"the server's own slip": {late, []auth.ExchangeOption{auth.WithChannelBinding(nil)}, auth.ErrSCRAMChannelBinding},
		} {
			final, err := s.Finish(here, refused.proof, refused.opts...)
			if !errors.Is(err, ErrFailed) || !errors.Is(err, refused.cause) || final != (auth.ServerFinalMessage{}) {
				t.Errorf("%s: %+v, %v", name, final, err)
			}
			if err.Error() != refused.cause.Error() {
				t.Errorf("%s reads %q to the log, want its cause", name, err)
			}
			if errors.Is(err, ErrThrottled) || errors.Is(err, ErrBusy) || errors.Is(err, ErrMalformed) {
				t.Errorf("%s reads as more than one refusal: %v", name, err)
			}
		}
	})
}

// A failed login keeps its attempt spent, so guesses run out, right ones after
// them included: the refusal is the limit's, whatever the hello holds
func TestGuessesRunOut(t *testing.T) {
	run(t, slow(3, 4), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		for range 3 {
			_, proof := begin(t, s, here, user, "another-password")
			if _, err := s.Finish(here, proof); !errors.Is(err, ErrFailed) {
				t.Fatal(err)
			}
		}
		for _, hello := range []auth.ClientFirstRequest{{Username: user, ClientNonce: "n"}, {}} {
			if _, err := s.Begin(here, hello); err != ErrThrottled {
				t.Fatalf("a fourth hello %+v: %v", hello, err)
			}
		}
		if s.Limit.Wait(here) == 0 {
			t.Fatal("a throttled client is told no wait")
		}
		begin(t, s, there, user, password)
	})
}

// A proof for no exchange its client holds costs an attempt as a hello does, and
// is not even checked once they are spent; another address may finish what one
// began, at that cost
func TestAStrayProofCostsAnAttempt(t *testing.T) {
	run(t, slow(3, 4), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		stray := auth.ClientFinalRequest{FullNonce: "stray", ClientProof: "AAAA"}
		for range 3 {
			if _, err := s.Finish(here, stray); !errors.Is(err, ErrFailed) {
				t.Fatal(err)
			}
		}
		if _, err := s.Finish(here, stray); err != ErrThrottled {
			t.Fatalf("a fourth stray proof: %v", err)
		}
		_, moved := begin(t, s, there, user, password)
		if _, err := s.Finish(here, moved); err != ErrThrottled {
			t.Fatalf("a client out of attempts finished another's exchange: %v", err)
		}
		elsewhere := limit.Name("elsewhere")
		if _, err := s.Finish(elsewhere, moved); err != nil {
			t.Fatalf("an exchange that moved: %v", err)
		}
		if n := left(s, elsewhere); n != 2 {
			t.Fatalf("%d attempts left after finishing an exchange that moved, of 3", n)
		}
		if n := slots(s, there); n != 2 { // its attempts, one of its slots still held
			t.Fatalf("%d attempts at once where the exchange began", n)
		}
	})
}

// An exchange holds its slot from the challenge to its proof, or for the
// server's own timeout, whatever that is; past its slots a client waits
func TestAnUnfinishedExchangeHoldsItsSlot(t *testing.T) {
	run(t, slow(100, 2), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		_, first := begin(t, s, here, user, password)
		begin(t, s, here, user, password)
		hello := auth.ClientFirstRequest{Username: user, ClientNonce: "n"}
		if _, err := s.Begin(here, hello); err != ErrThrottled {
			t.Fatalf("a third exchange at once: %v", err)
		}
		if _, err := s.Finish(here, first); err != nil {
			t.Fatal(err)
		}
		if n := slots(s, here); n != 1 {
			t.Fatalf("%d slots free once one of two finished", n)
		}
		time.Sleep(time.Minute - 1)
		if n := slots(s, here); n != 1 {
			t.Fatalf("%d slots free before the timeout", n)
		}
		time.Sleep(1)
		if n := slots(s, here); n != 2 {
			t.Fatalf("%d slots free after the timeout", n)
		}
	}, auth.WithHandshakeTimeout(time.Minute))
}

// Hellos that arrive together hold a slot each: one that is answered releases
// no other's
func TestHellosAtOnceHoldASlotEach(t *testing.T) {
	run(t, slow(100, 8), func(t *testing.T, s *Server, scram *auth.ScramServer) {
		inner := s.Scram
		outer := Server{Limit: s.Limit, Scram: func() *auth.ScramServer {
			// another hello of the same client runs start to end while this one
			// has its slot and no challenge yet
			begin(t, &Server{Scram: inner, Limit: s.Limit}, here, user, password)
			return scram
		}}
		_, proof := begin(t, &outer, here, user, password)
		if n := slots(s, here); n != 6 {
			t.Fatalf("%d slots free of 8 beside two exchanges", n)
		}
		s.Finish(here, proof)
		if n := left(s, here); n != 98 {
			t.Fatalf("%d attempts left of 100 after two hellos: a proof was charged as a stray one", n)
		}
	})
}

// An abandoned exchange gives its slot and the server's handshake back at once,
// and only to whom it belongs; its attempt stays spent
func TestAnAbandonedExchangeEndsAtOnce(t *testing.T) {
	run(t, slow(5, 1), func(t *testing.T, s *Server, scram *auth.ScramServer) {
		_, proof := begin(t, s, here, user, password)
		s.Abandon(there, proof.FullNonce)
		if _, err := s.Finish(here, proof); err != nil {
			t.Fatalf("an exchange that another client abandoned: %v", err)
		}
		_, proof = begin(t, s, here, user, password)
		s.Abandon(here, proof.FullNonce)
		if _, err := scram.ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof); !errors.Is(err, auth.ErrSCRAMInvalidNonce) {
			t.Fatalf("the abandoned handshake is still pending: %v", err)
		}
		if n := left(s, here); n != 3 {
			t.Fatalf("%d attempts left of 5 after an exchange and an abandoned one", n)
		}
		_, proof = begin(t, s, there, user, password)
		s.Scram = func() *auth.ScramServer { return nil }
		s.Abandon(there, proof.FullNonce)
		if n := slots(s, there); n != 1 {
			t.Fatal("an exchange of a server that is gone keeps its slot")
		}
	})
}

// A proof whose credential a store cannot tell ends its exchange: the slot is
// free, so a handshake left behind would be one that no limit counts
func TestAProofThatCannotBeRefreshedEndsItsExchange(t *testing.T) {
	run(t, slow(5, 1), func(t *testing.T, s *Server, scram *auth.ScramServer) {
		_, proof := begin(t, s, here, user, password)
		s.Refresh = func(*auth.ScramServer, string) error { return io.ErrUnexpectedEOF }
		if _, err := s.Finish(here, proof); !errors.Is(err, ErrBusy) || !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("a proof while the store is down: %v", err)
		}
		if name := scram.HandshakeUser(proof.FullNonce); name != "" {
			t.Fatalf("the exchange of %q is still open", name)
		}
	})
}

// A hello the server refuses holds no slot, whether it was malformed, the
// server is gone or asking for it failed; its attempt stays spent
func TestARefusedHelloHoldsNoSlot(t *testing.T) {
	run(t, slow(10, 1), func(t *testing.T, s *Server, scram *auth.ScramServer) {
		hello := auth.ClientFirstRequest{Username: user, ClientNonce: "n"}
		refused := func(what string, first auth.ClientFirstRequest, want, cause error) {
			t.Helper()
			if _, err := s.Begin(here, first); !errors.Is(err, want) || cause != nil && !errors.Is(err, cause) {
				t.Fatalf("%s: %v", what, err)
			}
		}
		refused("no username", auth.ClientFirstRequest{ClientNonce: "n"}, ErrMalformed, auth.ErrSCRAMInvalidUsername)
		refused("no nonce", auth.ClientFirstRequest{Username: user}, ErrMalformed, auth.ErrSCRAMInvalidNonce)
		running := s.Scram
		s.Scram = func() *auth.ScramServer { return nil }
		refused("no server", hello, ErrBusy, nil)
		if _, err := s.Finish(there, auth.ClientFinalRequest{FullNonce: "n"}); !errors.Is(err, ErrBusy) {
			t.Fatalf("a proof with no server: %v", err)
		}
		s.Scram = running
		s.Refresh = func(*auth.ScramServer, string) error { return io.ErrUnexpectedEOF }
		refused("a store that is down", hello, ErrBusy, io.ErrUnexpectedEOF)
		s.Refresh = func(*auth.ScramServer, string) error { panic("the store is gone") }
		func() {
			defer func() { recover() }()
			s.Begin(here, hello)
		}()
		s.Refresh = nil
		scram.Stop()
		refused("a stopped server", hello, ErrBusy, auth.ErrSCRAMStopped)
		if _, err := s.Finish(there, auth.ClientFinalRequest{FullNonce: "n"}); !errors.Is(err, ErrBusy) || !errors.Is(err, auth.ErrSCRAMStopped) || errors.Is(err, ErrFailed) {
			t.Fatalf("a proof to a stopped server: %v", err)
		}
		if n := left(s, here); n != 4 {
			t.Fatalf("%d attempts left of 10 after six refused hellos, on the one slot", n)
		}
	})
}

// Refresh runs under the limit, once a step, for the name the step is about: a
// name that is none and a proof for no exchange ask a store nothing
func TestRefreshIsAskedUnderTheLimit(t *testing.T) {
	run(t, slow(2, 4), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		var asked []string
		s.Refresh = func(_ *auth.ScramServer, name string) error { asked = append(asked, name); return nil }
		_, proof := begin(t, s, here, user, password)
		s.Finish(here, proof)
		for range 5 {
			s.Begin(here, auth.ClientFirstRequest{Username: "nobody", ClientNonce: "n"})
		}
		s.Finish(there, auth.ClientFinalRequest{FullNonce: "stray"})
		s.Begin(there, auth.ClientFirstRequest{Username: "no,name", ClientNonce: "n"})
		_, moved := begin(t, s, limit.Name("elsewhere"), user, password)
		s.Finish(here, moved) // which has no attempt left
		if want := []string{user, user, "nobody", user}; !slices.Equal(asked, want) {
			t.Fatalf("asked for %q, want %q", asked, want)
		}
	})
}

// A credential that changes in the store between a hello and its proof ends the
// exchange, whoever says hello for the name meanwhile: what succeeds was proved
// with the credential the store had when the proof came
func TestAChangedCredentialEndsTheExchange(t *testing.T) {
	run(t, slow(100, 100), func(t *testing.T, s *Server, _ *auth.ScramServer) {
		stored := credential
		s.Refresh = func(scram *auth.ScramServer, name string) error {
			if name != user || stored == nil {
				scram.RemoveCredential(name)
				return nil
			}
			return scram.AddCredential(stored)
		}
		_, before := begin(t, s, here, user, password)
		_, beside := begin(t, s, here, user, password)
		changed, err := auth.NewCredential(user, "another-password", auth.WithCost(credential.Cost()))
		if err != nil {
			t.Fatal(err)
		}
		stored = changed
		if _, err := s.Finish(here, before); !errors.Is(err, ErrFailed) {
			t.Fatalf("a proof of the old password: %v", err)
		}
		_, after := begin(t, s, there, user, "another-password")
		if _, err := s.Finish(here, beside); !errors.Is(err, ErrFailed) {
			t.Fatalf("a proof of the old password beside a hello for the new: %v", err)
		}
		if _, err := s.Finish(there, after); err != nil {
			t.Fatalf("the new password, first tried: %v", err)
		}
		_, removed := begin(t, s, here, user, "another-password")
		stored = nil
		if _, err := s.Finish(here, removed); !errors.Is(err, ErrFailed) {
			t.Fatalf("a proof for a user removed meanwhile: %v", err)
		}
	})
}
