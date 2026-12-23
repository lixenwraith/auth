package limit

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"runtime"
	"slices"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func ip(s string) Key { return Addr(netip.MustParseAddr(s)) }

// in48 is a client of 2001:db8:<net>::/48, by its /64
func in48(net, host int) Key {
	return Addr(netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, 4: byte(net >> 8), 5: byte(net), 6: byte(host >> 8), 7: byte(host), 15: 1}))
}

// A client is an address, or for IPv6 its /64, link-local too, where the zone
// tells one link's from another's; a NAT64 address is the client whose IPv4
// address it carries
func TestKeyGroupsOneHostsAddresses(t *testing.T) {
	for _, c := range []struct {
		a, b string
		same bool
	}{
		{"192.0.2.1", "::ffff:192.0.2.1", true},
		{"192.0.2.1", "192.0.2.2", false},
		{"192.0.2.1", "64:ff9b::192.0.2.1", true},
		{"64:ff9b::192.0.2.1", "64:ff9b::192.0.2.2", false},
		{"64:ff9b::192.0.2.1%eth0", "192.0.2.1", true},
		{"64:ff9b::1:192.0.2.1", "192.0.2.1", false},
		{"2001:db8:1:2::1", "2001:db8:1:2:ffff::9", true},
		{"2001:db8:1:2::1", "2001:db8:1:3::1", false},
		{"2001:db8:1:2::1%eth0", "2001:db8:1:2::1", true},
		{"fe80::1%eth0", "fe80::2%eth0", true},
		{"fe80::1%eth0", "fe80::1%eth1", false},
		{"fe80::1%a-zone-of-16-by", "fe80::1", false},
		{"fe80::1%a-zone-of-16-byt", "fe80::1", true},
	} {
		if a, b := ip(c.a), ip(c.b); (a == b) != c.same {
			t.Errorf("%s counts as %q, %s as %q; same: %v", c.a, a, c.b, b, c.same)
		}
	}
	for want, k := range map[string]Key{
		"192.0.2.1": ip("::ffff:192.0.2.1"), "2001:db8:1:2::/64": ip("2001:db8:1:2::1"),
		"fe80::/64%eth0": ip("fe80::1%eth0"), "alice": Name("alice"), "invalid IP": Addr(netip.Addr{}),
	} {
		if k.String() != want {
			t.Errorf("%q reads %q", want, k)
		}
	}
}

// No name is an address's client, whatever it spells; an unknown address and an
// empty name are one client, held to a budget as any other
func TestANameIsNoAddress(t *testing.T) {
	for _, text := range []string{"192.0.2.1", "2001:db8:1:2::", "2001:db8:1:2::/64"} {
		if Name(text) == ip("192.0.2.1") || Name(text) == ip("2001:db8:1:2::1") {
			t.Errorf("the name %q is an address's client", text)
		}
	}
	table := New(Limits{Burst: 1, Rate: 1})
	if !table.Take(Addr(netip.Addr{})) || table.Take(Name("")) {
		t.Fatal("clients nobody knows have a budget each, or none")
	}
}

// A client has its burst at once and one attempt more each 1/Rate, however often
// it was refused meanwhile, and never more than the burst
func TestABurstRefillsAtTheRate(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table, k := New(Limits{Burst: 10, Rate: 10.0 / 60}), ip("192.0.2.1")
		passed := func() (n int) {
			for range 30 {
				if table.Take(k) {
					n++
				}
			}
			return n
		}
		for _, step := range []struct {
			after time.Duration
			want  int
		}{{0, 10}, {5 * time.Second, 0}, {time.Second, 1}, {12 * time.Second, 2}, {time.Hour, 10}} {
			time.Sleep(step.after)
			if n := passed(); n != step.want {
				t.Fatalf("%v on, %d attempts passed, want %d", step.after, n, step.want)
			}
		}
		if !table.Take(ip("192.0.2.2")) {
			t.Fatal("one client's attempts spent another's")
		}
	})
}

// Rates past a Duration's range, either way, limit as far as one goes: the
// slowest admits its burst and no more, the fastest never stalls
func TestARateOutsideADurationStillLimits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		k := ip("192.0.2.1")
		for _, rate := range []float64{1e-11, math.SmallestNonzeroFloat64} {
			slow := New(Limits{Burst: 2.5, Rate: rate})
			if !slow.Take(k) || !slow.Take(k) || slow.Take(k) {
				t.Fatalf("a burst of 2.5 at %v a second does not admit two", rate)
			}
			time.Sleep(24 * time.Hour)
			if slow.Take(k) {
				t.Fatalf("a client refilled at %v a second is given its burst again after a day", rate)
			}
		}
		fast := New(Limits{Burst: math.MaxFloat64, Rate: math.MaxFloat64})
		for range 1000 {
			if !fast.Take(k) {
				t.Fatal("the fastest rate refused")
			}
		}
		if quick := New(Limits{Burst: 2, Rate: 1e10}); !quick.Take(k) || !quick.Take(k) || quick.Take(k) {
			t.Fatal("at ten a nanosecond a burst of two is not two at once")
		}
	})
}

// Wait tells when Take admits a client again, to the nanosecond where it waits
// for its burst alone, and is never zero where Take refuses
func TestWaitTellsWhenTakeAdmits(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table, k := New(Limits{Burst: 3, Rate: 0.7, Slots: 4}), ip("192.0.2.1")
		for range 3 {
			if table.Wait(k) != 0 || !table.Take(k) {
				t.Fatal("a wait inside the burst")
			}
			table.Release(k)
		}
		for range 5 {
			wait := table.Wait(k)
			if wait <= 0 || wait > 2*time.Second || table.Take(k) {
				t.Fatalf("a spent burst says to wait %v", wait)
			}
			time.Sleep(wait - 1)
			if table.Take(k) {
				t.Fatalf("admitted before the %v it was told", wait)
			}
			time.Sleep(1)
			if table.Wait(k) != 0 || !table.Take(k) {
				t.Fatalf("refused after the %v it was told", wait)
			}
			table.Release(k)
		}
	})
	slots := New(Limits{Slots: 1})
	slots.Take(ip("192.0.2.1"))
	full := New(Limits{Burst: 1, Rate: 0.1, Keys: 1})
	full.Take(ip("192.0.2.1"))
	for name, wait := range map[string]time.Duration{
		"a taken slot": slots.Wait(ip("192.0.2.1")),
		"a full table": full.Wait(ip("192.0.2.2")),
		"no table's":   New(Limits{}).Wait(ip("192.0.2.1")),
		"another's /48": func() time.Duration {
			l := New(Limits{Slots: 1, Keys: 16})
			l.Take(in48(0, 0))
			return l.Wait(in48(0, 1))
		}(),
	} {
		if wait <= 0 {
			t.Errorf("%s: refused, and told to wait %v", name, wait)
		}
	}
}

// A refund returns one attempt, and never more than the burst
func TestARefundNeverPassesTheBurst(t *testing.T) {
	table, k := New(Limits{Burst: 2, Rate: 0.001}), ip("192.0.2.1")
	table.Take(k)
	table.Take(k)
	table.Refund(k)
	if !table.Take(k) || table.Take(k) {
		t.Fatal("a refund is not one attempt")
	}
	for range 5 {
		table.Refund(k)
	}
	if !table.Take(k) || !table.Take(k) || table.Take(k) {
		t.Fatal("five refunds do not leave the burst of two")
	}
	table.Refund(ip("192.0.2.9")) // whom the table never saw
	table.Take(ip("192.0.2.2"))
	table.Refund(ip("192.0.2.2")) // who owes nothing, and need not wait behind the first
	if len(table.clients) != 1 {
		t.Fatalf("%d clients are tracked, of whom one owes", len(table.clients))
	}
	slot := New(Limits{Burst: 2, Rate: 0.001, Slots: 1})
	slot.Take(k)
	if slot.Refund(k); slot.Take(k) {
		t.Fatal("a refund freed the slot of an attempt that goes on")
	}
}

// An attempt takes a slot until it is released, or done under the id that holds
// it, or that id's time is up: whichever comes, it frees one slot, once
func TestASlotIsFreedOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table, k := New(Limits{Slots: 2}), ip("192.0.2.1")
		free := func() (n int) {
			for table.Take(k) {
				n++
			}
			for range n {
				table.Release(k)
			}
			return n
		}
		hold := func(id string, d time.Duration) {
			if !table.Take(k) {
				t.Fatalf("no slot for %q", id)
			}
			table.Hold(k, id, d)
		}
		want := func(what string, n int) {
			t.Helper()
			if got := free(); got != n {
				t.Fatalf("%s: %d slots free, want %d", what, got, n)
			}
		}
		want("at first", 2)
		hold("a", time.Minute)
		want("one held", 1)
		if table.Done(ip("192.0.2.2"), "a") || table.Done(k, "b") || !table.Done(k, "a") || table.Done(k, "a") {
			t.Fatal("Done took another client's hold, an unknown id or an ended one, or missed one held")
		}
		want("done", 2)
		for range 3 { // with no slot taken, neither frees nor holds one
			table.Release(k)
			table.Hold(k, "none", time.Minute)
		}
		want("released past the last", 2)
		hold("a", time.Minute)
		hold("a", time.Minute)
		want("one id held twice", 1)
		hold("short", time.Second) // ends first, held last
		want("both held", 0)
		time.Sleep(time.Second)
		if table.Done(k, "short") {
			t.Fatal("a hold is there when its time is up")
		}
		want("the shorter one's time up", 1)
		time.Sleep(time.Minute)
		want("all time up", 2)
		if len(table.clients) != 0 || len(table.holds) != 0 {
			t.Fatalf("%d clients and %d holds are left of nothing", len(table.clients), len(table.holds))
		}
	})
}

// A table keeps to its keys and refuses a new client past them, never one it
// tracks; a client that owes nothing makes room, one that holds a slot does not
func TestAFullTableRefusesNewClients(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := New(Limits{Burst: 2, Rate: 0.1, Slots: 2, Keys: 3})
		held := ip("192.0.2.1")
		table.Take(held)
		for _, k := range []Key{ip("192.0.2.2"), ip("192.0.2.3")} {
			table.Take(k)
			table.Release(k)
		}
		if table.Take(ip("192.0.2.4")) {
			t.Fatal("a fourth client in a table of three")
		}
		if !table.Take(ip("192.0.2.2")) {
			t.Fatal("a client the table tracks was refused for want of room")
		}
		table.Release(ip("192.0.2.2"))
		if wait := table.Wait(ip("192.0.2.4")); wait != 10*time.Second {
			t.Fatalf("a new client is told %v, where the first owes ten seconds", wait)
		}
		time.Sleep(10 * time.Second)
		if !table.Take(ip("192.0.2.4")) {
			t.Fatal("no room when a client owed nothing any more")
		}
		table.Release(ip("192.0.2.4"))
		time.Sleep(time.Hour)
		table.Wait(ip("192.0.2.9"))
		if len(table.clients) != 1 || table.clients[held] == nil {
			t.Fatalf("%d clients after an hour, want the one with a slot", len(table.clients))
		}
	})
	if table := New(Limits{Slots: 1}); table.keys != DefaultKeys {
		t.Fatalf("%d keys by default", table.keys)
	}
}

// The 65,536 /64s of a /48 are free to whoever holds it, so between them they
// take a sixteenth of a table's keys and of the pool its slots stand for, and
// give both back; IPv4 and link-local clients have no such share
func TestA48HoldsASixteenthOfATable(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		keys := New(Limits{Burst: 1, Rate: 1, Keys: 1024})
		for i := range 64 {
			if !keys.Take(in48(0, i<<10)) { // across the whole /48
				t.Fatalf("a /48's client %d was refused", i)
			}
		}
		if keys.Take(in48(0, 64)) || !keys.Take(in48(1, 0)) || !keys.Take(ip("192.0.2.1")) {
			t.Fatal("a /48 took more than its keys, or another client's")
		}
		time.Sleep(time.Second)
		if !keys.Take(in48(0, 64)) || len(keys.nets) != 1 {
			t.Fatalf("a /48 is not given its keys back, or %d are kept", len(keys.nets))
		}

		slots := New(Limits{Slots: 4, Pool: 128})
		for i := range 8 {
			if !slots.Take(in48(0, i/4)) {
				t.Fatalf("a /48's slot %d was refused", i)
			}
			if i%2 == 0 {
				slots.Hold(in48(0, i/4), fmt.Sprint(i), time.Minute)
			}
		}
		if slots.Take(in48(0, 9)) || !slots.Take(in48(1, 0)) {
			t.Fatal("a /48 took more than its slots, or another's")
		}
		slots.Release(in48(0, 0))
		if !slots.Take(in48(0, 9)) || slots.Take(in48(0, 10)) {
			t.Fatal("a /48's released slot is not one")
		}
		slots.Done(in48(0, 1), "4")
		if !slots.Take(in48(0, 9)) || slots.Take(in48(0, 10)) {
			t.Fatal("a /48's finished hold is not one slot")
		}
		time.Sleep(time.Minute) // three holds were left
		for i := range 4 {
			if got := slots.Take(in48(0, 20)); got != (i < 3) {
				t.Fatalf("attempt %d after the holds' time was up: %v", i, got)
			}
		}
		small := New(Limits{Slots: 4, Pool: 8})
		if !small.Take(in48(0, 0)) || small.Take(in48(0, 1)) {
			t.Fatal("a /48 has no slot of a small pool, or more than one")
		}
		for i := range 1000 {
			if link := ip(fmt.Sprintf("fe80::1%%eth%d", i)); !slots.Take(link) {
				t.Fatal("link-local clients share a /48's slots")
			}
		}
	})
}

// Only the ends of the orders are read: a client or a hold whose time is up
// behind one that is not stays, where a scan would have found it, and an
// attempt in a table of thousands costs no more than in one of ten
func TestAnAttemptReadsTheFrontAlone(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := New(Limits{Burst: 100, Rate: 1})
		for range 100 {
			table.Take(ip("192.0.2.1"))
		}
		for i := range 5 {
			table.Take(in48(i, 0))
		}
		time.Sleep(50 * time.Second)
		table.Take(ip("192.0.2.9"))
		if len(table.clients) != 7 {
			t.Fatalf("%d clients are tracked: more than the front was read", len(table.clients))
		}
		time.Sleep(50 * time.Second)
		table.Wait(ip("192.0.2.9"))
		if len(table.clients) != 0 {
			t.Fatalf("%d clients are left when the front owed nothing", len(table.clients))
		}
	})
}

// Once a flood has gone its room is given back: the maps are made anew, not
// cloned with their room, and what they still hold is found
func TestAFloodsMemoryIsGivenBack(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		table := New(Limits{Burst: 1, Rate: 1, Slots: 1})
		stays := ip("192.0.2.1")
		table.Take(stays)
		table.Hold(stays, "x", time.Hour)
		for i := range 4096 {
			table.Take(in48(i, 0))
			table.Hold(in48(i, 0), "x", time.Second)
		}
		if table.peak != 4097 {
			t.Fatalf("a peak of %d", table.peak)
		}
		heap := func() uint64 {
			var m runtime.MemStats
			runtime.GC()
			runtime.ReadMemStats(&m)
			return m.HeapAlloc
		}
		flooded := heap()
		time.Sleep(time.Second)
		table.Wait(stays)
		if freed := int64(flooded - heap()); freed < 1650<<10 { // of 1760, where any map kept its room it is 1520 at most
			t.Fatalf("the flood gave %d KiB back", freed>>10)
		}
		if table.peak > roomy || len(table.clients) != 1 || len(table.nets) != 0 {
			t.Fatalf("after the flood, room for %d, %d clients, %d /48s", table.peak, len(table.clients), len(table.nets))
		}
		if table.Take(stays) || !table.Done(stays, "x") || !table.Take(stays) {
			t.Fatal("the client that stayed lost its slot with the flood")
		}
	})
}

// Limits that would not limit as written are refused, and a table made of them
// admits nobody
func TestLimitsThatDoNotLimitAdmitNobody(t *testing.T) {
	for name, l := range map[string]Limits{
		"none":                     {},
		"only keys":                {Keys: 10},
		"a rate with no burst":     {Rate: 1},
		"a burst under one":        {Burst: 0.9, Rate: 1},
		"a burst with no rate":     {Burst: 1, Slots: 1},
		"a pool with no slots":     {Burst: 1, Rate: 1, Pool: 16},
		"a negative rate":          {Burst: 1, Rate: -1, Slots: 1},
		"a negative burst":         {Burst: -1, Slots: 1},
		"a rate that is none":      {Burst: 1, Rate: math.NaN(), Slots: 1},
		"a burst that is none":     {Burst: math.NaN(), Rate: 1},
		"an endless rate":          {Burst: 1, Rate: math.Inf(1)},
		"an endless burst":         {Burst: math.Inf(1), Rate: 1},
		"negative slots":           {Burst: 1, Rate: 1, Slots: -1},
		"a negative pool":          {Slots: 1, Pool: -1},
		"a negative count of keys": {Slots: 1, Keys: -1},
	} {
		if err := l.Validate(); !errors.Is(err, ErrLimits) {
			t.Errorf("%s: %v", name, err)
		}
		if New(l).Take(ip("192.0.2.1")) {
			t.Errorf("%s: a table of it admits", name)
		}
	}
	for _, l := range []Limits{{Burst: 1, Rate: 0.5}, {Slots: 1}, {Burst: 10, Rate: 1, Slots: 4, Pool: 4096, Keys: 100}} {
		if err := l.Validate(); err != nil || !New(l).Take(ip("192.0.2.1")) {
			t.Errorf("%+v: %v, or admits nobody", l, err)
		}
	}
}

// Attempts arriving together never pass a client's burst or its slots
func TestAttemptsAtOnceKeepTheLimits(t *testing.T) {
	const clients, tries = 4, 64
	rate, slots := New(Limits{Burst: 10, Rate: 0.001}), New(Limits{Slots: 3})
	type result struct {
		k          int
		rate, slot bool
	}
	results := make(chan result)
	for i := range clients * tries {
		go func() {
			k := Name(fmt.Sprint(i % clients))
			results <- result{i % clients, rate.Take(k), slots.Take(k)}
		}()
	}
	var passed, taken [clients]int
	for range clients * tries {
		r := <-results
		if r.rate {
			passed[r.k]++
		}
		if r.slot {
			taken[r.k]++
		}
	}
	if passed != [clients]int{10, 10, 10, 10} || taken != [clients]int{3, 3, 3, 3} {
		t.Fatalf("%v of 10 attempts and %v of 3 slots", passed, taken)
	}
}

// Every call may come beside every other: what is taken, held, done, released and
// refunded at once leaves nothing behind, and CI's race detector finds nothing
func TestEveryCallBesideEveryOther(t *testing.T) {
	table := New(Limits{Burst: 1e6, Rate: 1, Slots: 1e6})
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Go(func() {
			k, id := Name(fmt.Sprint(i%2)), fmt.Sprint(i)
			for range 200 {
				table.Wait(k)
				if !table.Take(k) || !table.Take(k) {
					t.Error("refused inside its limits")
					return
				}
				table.Hold(k, id, time.Hour)
				table.Release(k)
				if !table.Done(k, id) {
					t.Error("a hold was lost")
					return
				}
				table.Refund(k)
				table.Refund(k)
			}
		})
	}
	wg.Wait()
	if consistent(t, table); len(table.clients) != 0 || len(table.holds) != 0 {
		t.Fatalf("%d clients and %d holds are left", len(table.clients), len(table.holds))
	}
}

// model is a Table with nothing kept from one call to the next but what each
// client did: every answer is counted from the start
type model struct {
	l       Limits
	clients []*tally
}

type tally struct {
	k      Key
	tokens float64
	at     time.Time
	taken  int
	held   map[string]time.Time
}

func (m *model) find(k Key, now time.Time) *tally {
	m.clients = slices.DeleteFunc(m.clients, func(c *tally) bool {
		for id, until := range c.held {
			if !until.After(now) {
				delete(c.held, id)
			}
		}
		c.tokens = min(m.l.Burst, c.tokens+now.Sub(c.at).Seconds()*m.l.Rate)
		c.at = now
		return c.taken+len(c.held) == 0 && c.tokens > m.l.Burst-1e-6
	})
	for _, c := range m.clients {
		if c.k == k {
			return c
		}
	}
	return nil
}

func (m *model) take(k Key, now time.Time) bool {
	c, slots := m.find(k, now), 0
	for _, other := range m.clients {
		if k.site().IsValid() && other.k.site() == k.site() {
			slots += other.taken + len(other.held)
		}
	}
	if c == nil {
		c = &tally{k: k, tokens: m.l.Burst, at: now, held: map[string]time.Time{}}
	}
	if m.l.Rate > 0 && c.tokens < 1-1e-6 ||
		m.l.Slots > 0 && c.taken+len(c.held) >= m.l.Slots || m.l.Pool > 0 && slots >= m.l.Pool/netShare {
		return false
	}
	c.tokens--
	if m.l.Slots > 0 {
		c.taken++
	}
	if !slices.Contains(m.clients, c) {
		m.clients = append(m.clients, c)
	}
	return true
}

// Whatever calls come in whatever order, a Table answers as the model does, and
// its counts, orders and maps agree with one another
func FuzzTable(f *testing.F) {
	f.Add([]byte{0, 0, 1, 0, 0, 2, 0, 0, 9, 40})
	f.Add([]byte("a table is taken, held, done and released in every order there is"))
	// attempt, hold, done; attempt, hold, its time up; attempt, release twice,
	// attempt; attempt, refund: each then left to rest, beside another's attempt
	for _, limits := range []byte{0, 1, 2, 3} {
		f.Add([]byte{limits, 0, 0, 2, 40, 3, 40, 0, 0, 2, 40, 6, 200, 0, 1, 0, 0, 4, 0, 4, 0, 0, 0, 5, 0, 6, 255, 0, 1, 6, 255, 6, 255, 0, 0})
	}
	clients := []Key{ip("192.0.2.1"), ip("fe80::1%eth0"), in48(0, 0), in48(0, 1), in48(0, 2), in48(1, 0), Name("alice"), {}}
	f.Fuzz(func(t *testing.T, ops []byte) {
		if len(ops) == 0 || len(ops) > 400 {
			return
		}
		limits := []Limits{
			{Burst: 3, Rate: 0.5}, {Slots: 2}, {Burst: 2.5, Rate: 1, Slots: 2, Pool: 48}, {Burst: 5, Rate: 3, Slots: 3},
		}[ops[0]%4]
		synctest.Test(t, func(t *testing.T) {
			table, want := New(limits), &model{l: limits}
			for i := 1; i+1 < len(ops); i += 2 {
				k, id := clients[ops[i+1]%8], fmt.Sprint(ops[i+1]>>3%4)
				now := time.Now()
				c := want.find(k, now)
				switch ops[i] % 7 {
				case 0, 1:
					wait := table.Wait(k)
					got, admits := table.Take(k), want.take(k, now)
					if got != admits || got != (wait == 0) {
						t.Fatalf("call %d: Take(%s) %v after Wait %v, the model %v", i, k, got, wait, admits)
					}
				case 2:
					life := time.Duration(ops[i+1]) * 50 * time.Millisecond
					table.Hold(k, id, life)
					if c != nil && c.taken > 0 {
						c.taken--
						c.held[id] = now.Add(life)
					}
				case 3:
					held := false
					if c != nil {
						_, held = c.held[id]
						delete(c.held, id)
					}
					if got := table.Done(k, id); got != held {
						t.Fatalf("call %d: Done(%s, %s) %v, the model %v", i, k, id, got, held)
					}
				case 4:
					table.Release(k)
					if c != nil && c.taken > 0 {
						c.taken--
					}
				case 5:
					table.Refund(k)
					if c != nil && limits.Rate > 0 {
						c.tokens = min(limits.Burst, c.tokens+1)
					}
				case 6:
					time.Sleep(time.Duration(ops[i+1]) * 25 * time.Millisecond)
				}
				consistent(t, table)
			}
		})
	})
}

// consistent holds what a table keeps twice to one count
func consistent(t *testing.T, table *Table) {
	t.Helper()
	resting, holds, nets, slots := 0, 0, map[netip.Prefix]int{}, map[netip.Prefix]int{}
	for c := table.resting.next; c != table.resting; c = c.next {
		if resting++; table.clients[c.key] != c || c.taken+c.held > 0 || c.next.prev != c {
			t.Fatalf("%s rests, and is unknown or has a slot", c.key)
		}
	}
	held := map[*client]int{}
	for h := table.order.next; h != table.order; h = h.next {
		if holds++; table.holds[h.holder] != h || h.next != table.order && h.next.until.Before(h.until) {
			t.Fatalf("the hold %q is unknown or out of order", h.id)
		}
		held[h.c]++
	}
	for k, c := range table.clients {
		if c.held != held[c] || c.taken < 0 || (c.next == nil) != (c.taken+c.held > 0) {
			t.Fatalf("%s: %d held of %d, %d taken, at rest %v", k, held[c], c.held, c.taken, c.next != nil)
		}
		if c.net != nil {
			nets[k.site()]++
			slots[k.site()] += c.taken + c.held
		}
	}
	if holds != len(table.holds) || len(nets) != len(table.nets) {
		t.Fatalf("%d holds of %d, %d /48s of %d", holds, len(table.holds), len(nets), len(table.nets))
	}
	for site, s := range table.nets {
		if s.clients != nets[site] || s.slots != slots[site] {
			t.Fatalf("%s: %d clients of %d, %d slots of %d", site, s.clients, nets[site], s.slots, slots[site])
		}
	}
}

// Any address makes a key that is its own: the key of the /64 it reads as, or
// of the address
func FuzzAddr(f *testing.F) {
	for _, s := range []string{"192.0.2.1", "::ffff:192.0.2.1", "64:ff9b::c000:201", "2001:db8::1", "fe80::1%eth0", "::", "64:ff9b::1:0:0"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		addr, err := netip.ParseAddr(s)
		if err != nil {
			return
		}
		k := Addr(addr)
		// a /64's first address may be a NAT64 one, which is another client
		if len(k.String()) > 64 || !nat64.Contains(k.addr.WithZone("")) && Addr(k.addr) != k {
			t.Fatalf("%q is the client %q, whose own address is %q's", s, k, Addr(k.addr))
		}
	})
}

// BenchmarkTake is one attempt of a client the table tracks, among as many as it
// holds, taken in turn; then a login's four calls
func BenchmarkTake(b *testing.B) {
	keys := make([]Key, DefaultKeys)
	for i := range keys {
		keys[i] = in48(i>>8, i&255)
	}
	b.Run("requests", func(b *testing.B) {
		table := New(Limits{Burst: 1000, Rate: 1})
		for i := 0; b.Loop(); i++ {
			table.Take(keys[i%len(keys)])
		}
	})
	b.Run("a login", func(b *testing.B) {
		table := New(Limits{Burst: 1000, Rate: 1, Slots: 4, Pool: 4096})
		for i := 0; b.Loop(); i++ {
			k := keys[i%len(keys)]
			table.Take(k)
			table.Hold(k, "nonce", 30*time.Second)
			table.Done(k, "nonce")
			table.Refund(k)
		}
	})
}
