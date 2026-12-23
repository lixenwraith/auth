// Package limit bounds what each client may attempt: a burst refilled at a
// rate, and how many attempts it leaves unfinished. A client is an address, an
// IPv6 one counted by its /64, or a name. A table full of clients refuses new
// ones: it fails closed.
package limit

import (
	"errors"
	"fmt"
	"maps"
	"math"
	"net/netip"
	"sync"
	"time"
)

const (
	// DefaultKeys is how many keys a table tracks where Limits.Keys is zero
	DefaultKeys = 65536

	netShare = 16                // a /48 holds at most 1/netShare of a table
	soon     = time.Second       // the wait told where another has to finish first
	maxFill  = 1e9 * time.Second // the longest refill, some 31 years, well inside a Duration
	roomy    = 1024              // clients under which the maps are never copied smaller
)

// nat64 is the well-known NAT64 prefix, whose addresses carry IPv4 clients
var nat64 = netip.MustParsePrefix("64:ff9b::/96")

// Key is whom a Table counts an attempt against. Keys compare with ==. The zero
// Key, what an unknown address and an empty name give, is a client like any
// other: whoever is not known shares one budget.
type Key struct {
	addr netip.Addr // an IPv4 address, or an IPv6 /64's first
	name string
}

// Addr is the client at addr: the address, or for IPv6 its /64, which one host
// usually holds whole. Link-local too, per zone: a peer picks any fe80::/64
// address, so per address it would escape its budget. An IPv4 address mapped
// into IPv6 or carried by NAT64 is the IPv4 client. A zone is an interface of
// this host's: strip it (WithZone("")) from an address a peer or a header wrote.
func Addr(addr netip.Addr) Key {
	addr = addr.Unmap()
	if addr.Is6() && nat64.Contains(addr.WithZone("")) {
		b := addr.As16()
		addr = netip.AddrFrom4([4]byte(b[12:]))
	}
	if !addr.Is6() {
		return Key{addr: addr}
	}
	first := netip.PrefixFrom(addr, 64).Masked().Addr()
	// An interface's name is under IFNAMSIZ, 16 bytes: a longer zone is none's
	if zone := addr.Zone(); addr.IsLinkLocalUnicast() && len(zone) < 16 {
		first = first.WithZone(zone)
	}
	return Key{addr: first}
}

// Name is a client known by name, such as an account, which no address equals.
// It is for a name that was proved: under one merely claimed, anyone could spend
// its owner's attempts.
func Name(name string) Key { return Key{name: name} }

// String is the name, the IPv4 address or the IPv6 /64, for a log
func (k Key) String() string {
	switch {
	case k.name != "":
		return k.name
	case !k.addr.Is6():
		return k.addr.String()
	}
	text := netip.PrefixFrom(k.addr, 64).String()
	if zone := k.addr.Zone(); zone != "" {
		text += "%" + zone
	}
	return text
}

// site is the /48 of a global IPv6 client, whose holder has 65,536 /64s for
// free; invalid for every other key
func (k Key) site() netip.Prefix {
	if !k.addr.Is6() || k.addr.IsLinkLocalUnicast() {
		return netip.Prefix{}
	}
	return netip.PrefixFrom(k.addr, 48).Masked()
}

// Limits is what a Table holds each client to. A zero field sets no such limit,
// but Keys, which has a default.
type Limits struct {
	Burst float64 // attempts at once, 1 or more where Rate is set
	Rate  float64 // attempts a second the burst is refilled at
	Slots int     // attempts unfinished at once
	Pool  int     // what the slots stand for in all, such as a server's handshakes: a /48 holds 1/16
	Keys  int     // clients tracked at once, past which a new one is refused; a /48 holds 1/16
}

// ErrLimits is Validate's: the limits are none a Table keeps
var ErrLimits = errors.New("limit: invalid limits")

// Validate reports limits that would not limit as written: none at all, a rate
// without a burst or a burst without a rate, a pool without slots, or a value
// that is negative or no number.
func (l Limits) Validate() error {
	switch {
	case !(l.Rate >= 0) || !(l.Burst >= 0) || math.IsInf(l.Rate, 1) || math.IsInf(l.Burst, 1):
		return fmt.Errorf("%w: a burst and a rate are finite and not negative", ErrLimits)
	case l.Slots < 0 || l.Pool < 0 || l.Keys < 0:
		return fmt.Errorf("%w: slots, a pool and keys are not negative", ErrLimits)
	case l.Rate == 0 && l.Slots == 0:
		return fmt.Errorf("%w: neither a rate nor slots", ErrLimits)
	case l.Rate > 0 && l.Burst < 1:
		return fmt.Errorf("%w: a rate needs a burst of 1 or more", ErrLimits)
	case l.Rate == 0 && l.Burst > 0:
		return fmt.Errorf("%w: a burst needs a rate", ErrLimits)
	case l.Pool > 0 && l.Slots == 0:
		return fmt.Errorf("%w: a pool needs slots", ErrLimits)
	}
	return nil
}

// Table holds each client to its Limits. An attempt spends one of the client's
// burst and takes a slot, which is released, or held under an id until it is
// done or its time is up. Clients that hold nothing and whose burst is whole are
// forgotten in the order they came to rest. An IPv6 /48 takes a sixteenth of the
// keys, and of the pool, at most. It is safe for concurrent use.
type Table struct {
	keys, netKeys   int
	slots, netSlots int           // 0: no cap
	every           time.Duration // one attempt's refill; 0: no rate
	fill            time.Duration // the whole burst's

	mu      sync.Mutex
	clients map[Key]*client
	nets    map[netip.Prefix]*share // the /48s clients belong to
	holds   map[holder]*hold
	peak    int     // most clients since the maps were made
	resting *client // the ring's head, next the one that has rested longest
	order   *hold   // the ring's head, next the hold that ends first
}

type client struct {
	key         Key
	net         *share    // its /48's, nil for none
	full        time.Time // when its burst is whole again: what is spent of it, as time
	taken, held int       // slots an attempt has, and an id
	prev, next  *client   // in Table.resting while it has no slot, else nil
}

// share is what one /48 holds of a table: its clients and their slots
type share struct {
	prefix         netip.Prefix
	clients, slots int
}

type holder struct {
	c  *client
	id string
}

type hold struct {
	holder
	until      time.Time
	prev, next *hold // in Table.order
}

// New is a table of l. Limits that Validate refuses make one that admits
// nobody: a mistake in them never leaves a server unlimited.
func New(l Limits) *Table {
	t := &Table{resting: new(client), order: new(hold)}
	t.resting.prev, t.resting.next = t.resting, t.resting
	t.order.prev, t.order.next = t.order, t.order
	t.clients, t.nets, t.holds = make(map[Key]*client), make(map[netip.Prefix]*share), make(map[holder]*hold)
	if l.Validate() != nil {
		return t // of no keys, so full
	}
	if t.keys = l.Keys; t.keys == 0 {
		t.keys = DefaultKeys
	}
	t.netKeys, t.slots = t.keys/netShare, l.Slots // a /48's first client is always let in
	if l.Pool > 0 {
		t.netSlots = max(l.Pool/netShare, 1)
	}
	if l.Rate > 0 {
		// as floats until both are inside a Duration, past which a conversion
		// is the platform's
		every := min(float64(time.Second)/l.Rate, float64(maxFill)/l.Burst)
		t.every = max(time.Duration(every), 1)
		t.fill = time.Duration(min(l.Burst*float64(t.every), float64(maxFill)))
	}
	return t
}

// Take admits an attempt by k: false when its burst or slots, or its /48's
// share, are spent, or when the table has no room for another client. One it
// admits is ended by Release or Hold where the table has Slots.
func (t *Table) Take(k Key) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now() // under the lock, so no attempt is judged by an earlier time than the last
	t.expire(now)
	c := t.clients[k]
	if t.wait(k, c, now) > 0 {
		return false
	}
	if c == nil {
		c = t.add(k)
	}
	c.unlink()
	c.full = later(c.full, now).Add(t.every)
	if t.slots > 0 {
		c.taken++
		c.count(1)
	}
	t.settle(c, now)
	return true
}

// Wait is how long until Take may admit k: zero when it would now. Where a slot
// or a place has to come free first it is a guess, a second at least for a slot.
func (t *Table) Wait(k Key) time.Duration {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.expire(now)
	return t.wait(k, t.clients[k], now)
}

// wait judges an attempt by k, whose client is c or nil for a new one: Take and
// Wait both go by it, so they never disagree. Caller holds mu, after expire.
func (t *Table) wait(k Key, c *client, now time.Time) time.Duration {
	var net *share
	if c != nil {
		net = c.net
	} else {
		net = t.nets[k.site()]
	}
	switch {
	case c == nil && (len(t.clients) >= t.keys || net != nil && net.clients >= t.netKeys):
		if first := t.resting.next; first != t.resting {
			return first.full.Sub(now)
		}
		return soon
	case t.netSlots > 0 && net != nil && net.slots >= t.netSlots,
		c != nil && t.slots > 0 && c.taken+c.held >= t.slots:
		return soon
	case c == nil:
		return 0
	}
	return max(later(c.full, now).Add(t.every).Sub(now)-t.fill, 0)
}

// Refund returns the attempt of k that turned out not to count, such as a login
// that succeeded. Refund a success only where what it made is bounded for its
// subject, or valid credentials make any number.
func (t *Table) Refund(k Key) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.clients[k]
	if c == nil {
		return
	}
	c.full = c.full.Add(-t.every)
	if now := time.Now(); c.next != nil && !c.full.After(now) {
		t.drop(c)
	}
}

// Hold moves a slot Take took to id until it is done, for as long as life. Without
// such a slot it holds nothing. Give one table holds of one life: a shorter one
// finds its place by a walk past those that end later.
func (t *Table) Hold(k Key, id string, life time.Duration) {
	t.mu.Lock()
	defer t.mu.Unlock()
	c := t.clients[k]
	if c == nil || c.taken == 0 {
		return
	}
	h := &hold{holder: holder{c, id}, until: time.Now().Add(life)}
	c.taken--
	c.held++
	if again := t.holds[h.holder]; again != nil {
		t.end(again)
	}
	t.holds[h.holder] = h
	at := t.order.prev
	for at.until.After(h.until) { // the head's end is zero, after none
		at = at.prev
	}
	h.prev, h.next = at, at.next
	h.prev.next, h.next.prev = h, h
}

// Done frees the slot id holds, reporting whether k held it
func (t *Table) Done(k Key, id string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	now := time.Now()
	t.expire(now)
	c := t.clients[k]
	h := t.holds[holder{c, id}]
	if h == nil {
		return false
	}
	t.end(h)
	t.settle(c, now)
	return true
}

// Release frees a slot Take took that no id holds
func (t *Table) Release(k Key) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if c := t.clients[k]; c != nil && c.taken > 0 {
		c.taken--
		c.count(-1)
		t.settle(c, time.Now())
	}
}

// expire ends the holds whose time is up and forgets the clients at the front
// that owe nothing, reading no further. One behind a client that still owes
// waits for it, a whole refill after it came to rest at most.
func (t *Table) expire(now time.Time) {
	for h := t.order.next; h != t.order && !h.until.After(now); h = t.order.next {
		t.end(h)
		t.settle(h.c, now)
	}
	for c := t.resting.next; c != t.resting && !c.full.After(now); c = t.resting.next {
		t.drop(c)
	}
}

// end forgets h and frees its slot
func (t *Table) end(h *hold) {
	delete(t.holds, h.holder)
	h.prev.next, h.next.prev = h.next, h.prev
	h.c.held--
	h.c.count(-1)
}

// settle puts a client without a slot last among the resting, or forgets one
// that owes nothing either. Caller holds mu.
func (t *Table) settle(c *client, now time.Time) {
	switch {
	case c.taken+c.held > 0:
	case !c.full.After(now):
		t.drop(c)
	default:
		c.prev, c.next = t.resting.prev, t.resting
		c.prev.next, c.next.prev = c, c
	}
}

// add makes the client of k, which wait has found room for
func (t *Table) add(k Key) *client {
	c := &client{key: k}
	if site := k.site(); site.IsValid() {
		if c.net = t.nets[site]; c.net == nil {
			c.net = &share{prefix: site}
			t.nets[site] = c.net
		}
		c.net.clients++
	}
	t.clients[k] = c
	t.peak = max(t.peak, len(t.clients))
	return c
}

// drop forgets a client, and its /48 with its last. A map keeps the room of its
// peak: once a flood has gone, copies give it back (maps.Clone would keep it).
func (t *Table) drop(c *client) {
	c.unlink()
	delete(t.clients, c.key)
	if s := c.net; s != nil {
		if s.clients--; s.clients == 0 {
			delete(t.nets, s.prefix)
		}
	}
	if t.peak > roomy && len(t.clients) < t.peak/4 {
		t.clients, t.nets, t.holds = fitted(t.clients), fitted(t.nets), fitted(t.holds)
		t.peak = len(t.clients)
	}
}

func fitted[K comparable, V any](m map[K]V) map[K]V {
	out := make(map[K]V, len(m))
	maps.Copy(out, m)
	return out
}

// unlink takes c from the resting, where it is
func (c *client) unlink() {
	if c.next != nil {
		c.prev.next, c.next.prev = c.next, c.prev
		c.prev, c.next = nil, nil
	}
}

// count adds n slots to what c's /48 holds
func (c *client) count(n int) {
	if c.net != nil {
		c.net.slots += n
	}
}

func later(a, b time.Time) time.Time {
	if a.After(b) {
		return a
	}
	return b
}
