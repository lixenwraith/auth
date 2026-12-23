// Package signed makes and checks Ed25519 statements read away from their
// signer: a message under a domain tag, a token whose JSON body carries its
// own window, and the set that lets a token be spent once. One algorithm and
// no negotiation: a token names none, and a verifier holds its keys.
package signed

import (
	"bytes"
	"container/heap"
	"crypto/ed25519"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"time"
)

const (
	// MaxBody bounds a token's body, in bytes, before its signature is checked
	MaxBody = 1024
	// MaxKeys is how many keys a verifier tries: the current and what a
	// rotation leaves, each a signature check a forged token costs
	MaxKeys = 4
)

var (
	ErrForm      = errors.New("signed: a token of another form")
	ErrKeys      = errors.New("signed: a verifier holds a domain and 1 to 4 keys of 32 bytes, a signer a key of 64")
	ErrSignature = errors.New("signed: not signed by a key it is checked against")
	ErrBody      = errors.New("signed: a body this verifier does not read")
	ErrLife      = errors.New("signed: no life, or a longer one than the verifier takes")
	ErrEarly     = errors.New("signed: from the future")
	ErrExpired   = errors.New("signed: expired")
	ErrWindows   = errors.New("signed: a verifier's windows are whole seconds, its Leeway zero or more and its MaxLife one or more")
)

// Message is the bytes a signature covers: the domain, a zero byte, then each
// field behind its length, so no statement of one domain reads as another's
// and no field runs into the next. A domain is a constant of the program,
// never input: Message panics on an empty one or one holding a zero byte,
// and Sign and Seal through it. Verify and Open refuse one instead.
func Message(domain string, fields ...[]byte) []byte {
	if !validDomain(domain) {
		panic("signed: a domain is a constant without a zero byte")
	}
	n := len(domain) + 1
	for _, f := range fields {
		n += binary.MaxVarintLen64 + len(f)
	}
	out := append(make([]byte, 0, n), domain...)
	out = append(out, 0)
	for _, f := range fields {
		out = binary.AppendUvarint(out, uint64(len(f)))
		out = append(out, f...)
	}
	return out
}

func validDomain(domain string) bool {
	return domain != "" && strings.IndexByte(domain, 0) < 0
}

// Sign is key's signature over Message(domain, fields...), nil for a key of
// another size
func Sign(key ed25519.PrivateKey, domain string, fields ...[]byte) []byte {
	if len(key) != ed25519.PrivateKeySize {
		return nil
	}
	return ed25519.Sign(key, Message(domain, fields...))
}

// Verify reports sig as key's over the same message. A key or a signature of
// another size is refused, where crypto/ed25519 would panic on the key, and a
// domain Message would panic on: a verifier's may come from a setting.
func Verify(key ed25519.PublicKey, sig []byte, domain string, fields ...[]byte) bool {
	return len(key) == ed25519.PublicKeySize && len(sig) == ed25519.SignatureSize && validDomain(domain) &&
		ed25519.Verify(key, Message(domain, fields...), sig)
}

// Token is a statement under a signature: the body as its signer marshaled
// it, kept byte for byte so a verifier checks what was signed, and the
// signature over it under the token's domain.
type Token struct {
	Body json.RawMessage `json:"body"`
	Sig  []byte          `json:"sig"`
}

// Body is what a token states: a JSON object that carries its own window, in
// Unix seconds on the wall clock, the one clock a signer and a verifier share
type Body interface {
	Window() (issued, expires int64)
}

// Seal signs body under domain. A body without a life, or past MaxBody once
// marshaled, is refused.
func Seal(key ed25519.PrivateKey, domain string, body Body) (*Token, error) {
	if len(key) != ed25519.PrivateKeySize {
		return nil, ErrKeys
	}
	if issued, expires := body.Window(); issued < 0 || expires <= issued {
		return nil, ErrLife
	}
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxBody {
		return nil, ErrForm
	}
	return &Token{Body: raw, Sig: ed25519.Sign(key, Message(domain, raw))}, nil
}

// Verifier is what a door checks one kind of token against: its domain, as
// Message takes one, the signer's keys through a rotation, the skew it allows
// either way and the longest life it takes. Without a MaxLife it takes none.
// The two windows count in whole seconds: a fraction of one is dropped.
type Verifier struct {
	Domain  string
	Keys    []ed25519.PublicKey
	Leeway  time.Duration
	MaxLife time.Duration
}

// Validate reports, before a first token, a verifier that opens nothing or
// reads its fields by another rule than they say: the domain and the keys
// under ErrKeys, the windows under ErrWindows. Open passes over a key of
// another size; here it is named.
func (v *Verifier) Validate() error {
	switch {
	case v == nil:
		return fmt.Errorf("%w: no verifier", ErrKeys)
	case !validDomain(v.Domain):
		return fmt.Errorf("%w: Domain is empty or holds a zero byte", ErrKeys)
	case len(v.Keys) == 0 || len(v.Keys) > MaxKeys:
		return fmt.Errorf("%w: Keys holds %d", ErrKeys, len(v.Keys))
	case v.Leeway < 0 || v.Leeway%time.Second != 0:
		return fmt.Errorf("%w: Leeway", ErrWindows)
	case v.MaxLife < time.Second || v.MaxLife%time.Second != 0:
		return fmt.Errorf("%w: MaxLife", ErrWindows)
	}
	for i, key := range v.Keys {
		if len(key) != ed25519.PublicKeySize {
			return fmt.Errorf("%w: Keys[%d] is of another size", ErrKeys, i)
		}
	}
	return nil
}

// Open checks t and decodes its body into body, a pointer: the size, then
// the signature under one of the keys, then a strict decode, then the window.
// body holds a statement to act on only when Open returns nil.
func (v *Verifier) Open(t *Token, body Body, now time.Time) error {
	if t == nil || len(t.Body) == 0 || len(t.Body) > MaxBody || len(t.Sig) != ed25519.SignatureSize {
		return ErrForm
	}
	if len(v.Keys) == 0 || len(v.Keys) > MaxKeys || !validDomain(v.Domain) {
		return ErrKeys
	}
	message := Message(v.Domain, t.Body)
	if !slices.ContainsFunc(v.Keys, func(key ed25519.PublicKey) bool {
		return len(key) == ed25519.PublicKeySize && ed25519.Verify(key, message, t.Sig)
	}) {
		return ErrSignature
	}
	dec := json.NewDecoder(bytes.NewReader(t.Body))
	dec.DisallowUnknownFields()
	if err := dec.Decode(body); err != nil {
		return ErrBody
	}
	if _, err := dec.Token(); err != io.EOF {
		return ErrBody
	}
	return v.Fresh(body, now)
}

// Fresh reads a body's window against now, Leeway either way: one from the
// future is as refused as a stale one. A holder picks a token to show by it;
// Open has already applied it.
func (v *Verifier) Fresh(body Body, now time.Time) error {
	issued, expires := body.Window()
	at, leeway, life := now.Unix(), int64(v.Leeway/time.Second), int64(v.MaxLife/time.Second)
	switch {
	case issued < 0 || expires <= issued || expires-issued > life:
		return ErrLife
	case issued-leeway > at:
		return ErrEarly
	case at-leeway > expires:
		return ErrExpired
	}
	return nil
}

// Spent is the tokens a door has taken, by id, so each admits once. It holds
// an id until its token can no longer verify, by the latest clock it has
// seen, which never runs back; at its bound a fresh id is refused too.
type Spent struct {
	max    int
	leeway int64 // seconds

	mu   sync.Mutex
	high int64 // the latest clock seen
	ids  map[string]struct{}
	ends ending // the same ids, the first to end on top
}

type spentID struct {
	id  string
	end int64 // the last second its token verifies
}

// ending is a container/heap of ids by their end
type ending []spentID

func (e ending) Len() int           { return len(e) }
func (e ending) Less(i, j int) bool { return e[i].end < e[j].end }
func (e ending) Swap(i, j int)      { e[i], e[j] = e[j], e[i] }
func (e *ending) Push(x any)        { *e = append(*e, x.(spentID)) }
func (e *ending) Pop() any {
	old := *e
	last := old[len(old)-1]
	*e = old[:len(old)-1]
	return last
}

// NewSpent is the set for tokens v opens, at most max ids at once; it panics
// without a bound. It keeps an id for the leeway v gives past its expiry.
func (v *Verifier) NewSpent(max int) *Spent {
	if max <= 0 {
		panic("signed: a spent set needs a bound")
	}
	return &Spent{max: max, leeway: int64(v.Leeway / time.Second), ids: make(map[string]struct{})}
}

// Spend records id for a body Open took and reports whether it was fresh.
// Call it last, once every other check has passed, or a refused token is spent.
func (s *Spent) Spend(id string, body Body, now time.Time) bool {
	_, expires := body.Window()
	end := expires + s.leeway
	s.mu.Lock()
	defer s.mu.Unlock()
	s.high = max(s.high, now.Unix())
	for len(s.ends) > 0 && s.ends[0].end < s.high {
		delete(s.ids, heap.Pop(&s.ends).(spentID).id)
	}
	if _, seen := s.ids[id]; seen || id == "" || end < s.high || len(s.ids) >= s.max {
		return false
	}
	s.ids[id] = struct{}{}
	heap.Push(&s.ends, spentID{id, end})
	return true
}
