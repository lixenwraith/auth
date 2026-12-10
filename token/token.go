// Package token makes and checks opaque bearer tokens: 32 random bytes as 43
// characters of unpadded base64url, kept only as their SHA-256. Table holds
// them in memory; a store that persists them keeps what Hash returns and
// applies the README's rules in its own statements.
package token

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"sync"
	"time"
)

const (
	// Bytes is a token's entropy and Len its length as issued
	Bytes = 32
	Len   = 43
)

// New is a fresh token and the hash a store keeps of it, never the token
func New() (token string, sum [sha256.Size]byte) {
	var raw [Bytes]byte
	rand.Read(raw[:])
	var text [Len]byte
	base64.RawURLEncoding.Encode(text[:], raw[:])
	return string(text[:]), sha256.Sum256(text[:])
}

// Valid reports a string New can return: Len characters of the alphabet, the
// last one of the sixteen that end 32 bytes
func Valid(token string) bool {
	if len(token) != Len {
		return false
	}
	for i := range Len - 1 {
		if sextet(token[i]) < 0 {
			return false
		}
	}
	last := sextet(token[Len-1])
	return last >= 0 && last&3 == 0
}

func sextet(c byte) int {
	switch {
	case c >= 'A' && c <= 'Z':
		return int(c - 'A')
	case c >= 'a' && c <= 'z':
		return int(c-'a') + 26
	case c >= '0' && c <= '9':
		return int(c-'0') + 52
	case c == '-':
		return 62
	case c == '_':
		return 63
	}
	return -1
}

// Hash is what a store looks a presented token up by. A string of any other
// shape is refused unhashed: a cookie may be as long as the request header.
func Hash(token string) (sum [sha256.Size]byte, ok bool) {
	if !Valid(token) {
		return sum, false
	}
	var text [Len]byte
	copy(text[:], token)
	return sha256.Sum256(text[:]), true
}

// Table is the tokens one issuer holds in memory, each naming its subject
// until its life ends on the monotonic clock. A full table, or a subject at
// its share of it, refuses a new token rather than end a live one.
type Table struct {
	life       time.Duration
	max, share int
	now        func() time.Time

	mu    sync.Mutex
	live  map[[sha256.Size]byte]*list.Element
	order *list.List // oldest first: one life makes issue order expiry order
	held  map[string]*holder
}

type session struct {
	sum   [sha256.Size]byte
	who   *holder
	until time.Time
}

// holder is one subject's name, kept once, and the tokens it holds
type holder struct {
	subject string
	n       int
}

// NewTable holds at most max live tokens, share of them a subject (0: any
// number up to max), each for life. It panics without a life or a bound.
func NewTable(life time.Duration, max, share int) *Table {
	if life <= 0 || max <= 0 {
		panic("token: a table needs a life and a bound")
	}
	if share <= 0 || share > max {
		share = max
	}
	return &Table{life: life, max: max, share: share, now: time.Now,
		live: make(map[[sha256.Size]byte]*list.Element), order: list.New(), held: make(map[string]*holder)}
}

// Issue opens a token for subject, or reports false while the table, or the
// subject's share of it, holds only live tokens
func (t *Table) Issue(subject string) (string, bool) {
	token, sum := New()
	t.mu.Lock()
	defer t.mu.Unlock()
	now := t.now()
	for e := t.order.Front(); e != nil && !now.Before(e.Value.(*session).until); e = t.order.Front() {
		t.drop(e)
	}
	h := t.held[subject]
	if len(t.live) >= t.max || h != nil && h.n >= t.share {
		return "", false
	}
	if h == nil {
		h = &holder{subject: subject}
		t.held[subject] = h
	}
	h.n++
	t.live[sum] = t.order.PushBack(&session{sum, h, now.Add(t.life)})
	return token, true
}

// Subject is the subject of the live token shown. An unknown, misshapen,
// ended or expired one names nobody, and nothing tells them apart.
func (t *Table) Subject(token string) (string, bool) {
	sum, ok := Hash(token)
	if !ok {
		return "", false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.live[sum]
	if e == nil {
		return "", false
	}
	s := e.Value.(*session)
	if !t.now().Before(s.until) {
		t.drop(e)
		return "", false
	}
	return s.who.subject, true
}

// End closes the token shown, reporting whether it was held
func (t *Table) End(token string) bool {
	sum, ok := Hash(token)
	if !ok {
		return false
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	e := t.live[sum]
	if e != nil {
		t.drop(e)
	}
	return e != nil
}

// EndSubject closes every token of subject and returns how many it held
func (t *Table) EndSubject(subject string) int {
	t.mu.Lock()
	defer t.mu.Unlock()
	h := t.held[subject]
	if h == nil {
		return 0
	}
	n := h.n
	for e := t.order.Front(); e != nil && h.n > 0; {
		next := e.Next()
		if e.Value.(*session).who == h {
			t.drop(e)
		}
		e = next
	}
	return n
}

func (t *Table) drop(e *list.Element) {
	s := t.order.Remove(e).(*session)
	delete(t.live, s.sum)
	if s.who.n--; s.who.n == 0 {
		delete(t.held, s.who.subject)
	}
}
