// Package login is a server's side of the SCRAM exchange under a limit: what a
// hello and a stray proof cost, how long an exchange holds its slot, and what a
// refusal tells. How the messages travel, whose address they came from and what
// a success is given are the caller's: it imports no net/http.
package login

import (
	"errors"

	"github.com/lixenwraith/auth"
	"github.com/lixenwraith/auth/limit"
)

// What a step is refused with, as errors.Is finds it, and all a client may be
// told. The error's text is the cause, for the log alone: it tells a wrong
// password from an exchange that ran out.
var (
	ErrThrottled = errors.New("login: too many attempts") // HTTP's 429, Limit.Wait its Retry-After
	ErrBusy      = errors.New("login: busy")              // 503
	ErrMalformed = errors.New("login: malformed hello")   // 400
	ErrFailed    = errors.New("login: failed")            // 401
)

type refusal struct{ reason, cause error }

func (r refusal) Error() string   { return r.cause.Error() }
func (r refusal) Unwrap() []error { return []error{r.reason, r.cause} }

// Server runs the two steps of an exchange for clients told apart by a key. It
// holds nothing of its own, so one may be made for each step.
type Server struct {
	// Scram is the server to ask, read once a step; nil, where none runs, is
	// ErrBusy
	Scram func() *auth.ScramServer
	// Limit needs Slots, the exchanges a client may leave unfinished: without
	// them it knows no exchange, and charges every proof as a stray one
	Limit *limit.Table
	// Refresh, where one is given, runs in each step once the attempt is charged:
	// it has scram hold username's credential as a store does now, or none, and
	// its error is ErrBusy. A proof is checked after it, so one that succeeds was
	// made with the credential Refresh saw.
	Refresh func(scram *auth.ScramServer, username string) error
}

// current is the server to ask, its credential for username refreshed; beside
// Refresh's error it is the one that was not
func (s *Server) current(username func(*auth.ScramServer) string) (*auth.ScramServer, error) {
	scram := s.Scram()
	if scram == nil {
		return nil, refusal{ErrBusy, errors.New("login: no scram server runs")}
	}
	if s.Refresh != nil {
		if name := username(scram); name != "" {
			if err := s.Refresh(scram, name); err != nil {
				return scram, refusal{ErrBusy, err}
			}
		}
	}
	return scram, nil
}

// Begin answers a hello of client k with its challenge. A hello is an attempt,
// and holds a slot until its proof, or for as long as the server waits for one.
// An unknown name is challenged as a known one is.
func (s *Server) Begin(k limit.Key, first auth.ClientFirstRequest) (auth.ServerFirstMessage, error) {
	if !s.Limit.Take(k) {
		return auth.ServerFirstMessage{}, ErrThrottled
	}
	held := false
	defer func() {
		if !held { // released twice, it would be the slot of k's next attempt
			s.Limit.Release(k)
		}
	}()
	if err := auth.ValidateUsername(first.Username); err != nil { // before a store is asked for it
		return auth.ServerFirstMessage{}, refusal{ErrMalformed, err}
	}
	scram, err := s.current(func(*auth.ScramServer) string { return first.Username })
	if err != nil {
		return auth.ServerFirstMessage{}, err
	}
	challenge, err := scram.ProcessClientFirstMessage(first.Username, first.ClientNonce)
	switch {
	case errors.Is(err, auth.ErrSCRAMInvalidNonce):
		return auth.ServerFirstMessage{}, refusal{ErrMalformed, err}
	case err != nil:
		return auth.ServerFirstMessage{}, refusal{ErrBusy, err}
	}
	s.Limit.Hold(k, challenge.FullNonce, scram.HandshakeTimeout())
	held = true
	return challenge, nil
}

// Finish checks a proof of client k and names who it proved. A proof for no
// exchange k holds, a stray one or one that comes too late or from another
// address, costs an attempt as a hello does. A success stays charged until the
// caller's Refund.
func (s *Server) Finish(k limit.Key, proof auth.ClientFinalRequest, opts ...auth.ExchangeOption) (auth.ServerFinalMessage, error) {
	if !s.Limit.Done(k, proof.FullNonce) {
		if !s.Limit.Take(k) {
			return auth.ServerFinalMessage{}, ErrThrottled
		}
		s.Limit.Release(k)
	}
	scram, err := s.current(func(scram *auth.ScramServer) string { return scram.HandshakeUser(proof.FullNonce) })
	if err != nil {
		if scram != nil {
			scram.Abandon(proof.FullNonce) // its slot is free already
		}
		return auth.ServerFinalMessage{}, err
	}
	final, err := scram.ProcessClientFinalMessage(proof.FullNonce, proof.ClientProof, opts...)
	switch {
	case errors.Is(err, auth.ErrSCRAMStopped):
		return auth.ServerFinalMessage{}, refusal{ErrBusy, err}
	case err != nil:
		return auth.ServerFinalMessage{}, refusal{ErrFailed, err}
	}
	return final, nil
}

// Refund returns the attempt of a login that succeeded. Call it only where what
// the login made is bounded for its subject, or one that proved a password makes
// any number of them.
func (s *Server) Refund(k limit.Key) { s.Limit.Refund(k) }

// Abandon ends an exchange of client k whose connection closed before its proof,
// so neither it nor its slot is held until the timeout. The attempt is spent.
func (s *Server) Abandon(k limit.Key, fullNonce string) {
	if !s.Limit.Done(k, fullNonce) {
		return
	}
	if scram := s.Scram(); scram != nil {
		scram.Abandon(fullNonce)
	}
}
