package token

import (
	"encoding/base64"
	"encoding/hex"
	"strconv"
	"strings"
	"testing"
	"time"
)

// vector is the token of bytes 0 to 31 and the SHA-256 sha256sum gives of it:
// what identity's sign_ins.token_hash and chess's reset rows already hold
const (
	vector    = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
	vectorSum = "ea866a757e4c38babfa8127cbe9a409d3e1f93a00ff1488ff735fcf917afffd0"
)

// A token's hash is the SHA-256 of the 43 characters as issued, so hashes a
// store wrote before this package still name their tokens
func TestHashIsTheSHA256OfTheTokenAsIssued(t *testing.T) {
	sum, ok := Hash(vector)
	if !ok || hex.EncodeToString(sum[:]) != vectorSum {
		t.Fatalf("Hash(vector) = %x, %v", sum, ok)
	}
	token, issued := New()
	if again, ok := Hash(token); !ok || again != issued || len(token) != Len {
		t.Fatalf("New's hash %x of %d characters, Hash's %x, %v", issued, len(token), again, ok)
	}
	if other, _ := New(); other == token {
		t.Fatal("two tokens alike")
	}
}

// Only a string New can return is hashed: another length, another alphabet,
// padding, or a last character that ends no 32 bytes is refused
func TestOnlyAnIssuedShapeIsHashed(t *testing.T) {
	for name, s := range map[string]string{
		"empty": "", "short": vector[1:], "long": vector + "A", "padded": vector[:Len-1] + "=",
		"standard alphabet": "+" + vector[1:], "space": " " + vector[1:], "newline": vector[:Len-1] + "\n",
		"trailing bits": vector[:Len-1] + "9", "high byte": "\xff" + vector[1:],
	} {
		if _, ok := Hash(s); ok || Valid(s) {
			t.Errorf("%s token %q was hashed", name, s)
		}
	}
}

// A misshapen token is refused before it is read: a megabyte of it costs no
// allocation and no more time than its length check
func TestAMisshapenTokenCostsNothing(t *testing.T) {
	huge := strings.Repeat("A", 1<<24)
	table := NewTable(time.Hour, 4, 0)
	if n := testing.AllocsPerRun(10, func() { Hash(huge); table.Subject(huge); table.End(huge) }); n != 0 {
		t.Fatalf("a misshapen token costs %v allocations", n)
	}
	start := time.Now()
	for range 100 {
		Hash(huge)
		table.Subject(huge)
		table.End(huge)
	}
	if took := time.Since(start); took > 50*time.Millisecond {
		t.Fatalf("300 misshapen tokens of 16 MiB took %v: they were read", took)
	}
}

// A token shown costs its lookup no allocation
func TestALookupAllocatesNothing(t *testing.T) {
	table := NewTable(time.Hour, 4, 0)
	token, _ := table.Issue("edge-01")
	if n := testing.AllocsPerRun(100, func() { table.Subject(token); table.Subject(vector) }); n != 0 {
		t.Fatalf("a lookup costs %v allocations", n)
	}
}

// clocked is a table on a clock the test steps
func clocked(life time.Duration, max, share int) (*Table, *time.Time) {
	now := time.Now()
	table := NewTable(life, max, share)
	table.now = func() time.Time { return now }
	return table, &now
}

// ordered counts the tokens in the order, which the table's map holds too
func ordered(table *Table) (n int) {
	for s := table.order.next; s != table.order; s = s.next {
		n++
	}
	return n
}

// A table may be held by value from its constructor on, as its lock allows
// until it is used: nothing in it points to where it was made
func TestATableIsHeldByValue(t *testing.T) {
	table := *NewTable(time.Hour, 4, 0)
	token, _ := table.Issue("u")
	table.Issue("u")
	if subject, live := table.Subject(token); !live || subject != "u" || ordered(&table) != 2 {
		t.Fatalf("a table held by value names %q, %v, %d in order", subject, live, ordered(&table))
	}
}

// Only a live token names its subject: an unknown, ended or expired one names
// nobody, alike, and an expired one leaves the table
func TestOnlyALiveTokenNamesItsSubject(t *testing.T) {
	table, now := clocked(time.Minute, 8, 0)
	token, ok := table.Issue("edge-01")
	if subject, live := table.Subject(token); !ok || !live || subject != "edge-01" {
		t.Fatalf("a live token names %q, %v", subject, live)
	}
	ended, _ := table.Issue("edge-01")
	if !table.End(ended) || table.End(ended) || table.End(vector) {
		t.Fatal("End reports a token it did not hold, or misses one it did")
	}
	expired, _ := table.Issue("edge-02")
	*now = now.Add(time.Minute)
	fresh, _ := table.Issue("edge-03")
	for name, shown := range map[string]string{"unknown": vector, "ended": ended, "expired": expired, "first": token} {
		if subject, live := table.Subject(shown); live || subject != "" {
			t.Errorf("%s token names %q, %v", name, subject, live)
		}
	}
	if subject, live := table.Subject(fresh); !live || subject != "edge-03" || len(table.live) != 1 || len(table.held) != 1 || ordered(table) != 1 {
		t.Fatalf("after expiry: %q, %v, %d tokens, %d subjects", subject, live, len(table.live), len(table.held))
	}
}

// A token lives exactly its life: shown an instant before its end it names
// its subject, at its end nobody
func TestATokenEndsAtItsLife(t *testing.T) {
	table, now := clocked(time.Minute, 8, 0)
	token, _ := table.Issue("u")
	*now = now.Add(time.Minute - 1)
	if _, live := table.Subject(token); !live {
		t.Fatal("a token ended before its life")
	}
	*now = now.Add(1)
	if subject, live := table.Subject(token); live || subject != "" {
		t.Fatalf("a token outlived its life, or its end still named %q", subject)
	}
}

// A token's end is on the monotonic clock: a step of the wall clock neither
// extends nor shortens it
func TestExpiryIsOnTheMonotonicClock(t *testing.T) {
	table := NewTable(time.Hour, 4, 0)
	table.Issue("u")
	if until := table.order.next.until; !strings.Contains(until.String(), " m=") {
		t.Fatalf("a token ends at %v, a wall clock time", until)
	}
}

// An issue reads the front of the order and no further: the first token to
// end is there, so a full table costs it no scan. A token aged out of its
// place, behind a live one, is therefore left for the front to reach.
func TestAnIssueReadsTheFrontOfTheOrderAlone(t *testing.T) {
	table, now := clocked(time.Minute, 2, 0)
	table.Issue("a")
	table.Issue("b")
	table.order.prev.until = now.Add(-time.Second)
	if _, ok := table.Issue("c"); ok || len(table.live) != 2 {
		t.Fatalf("an issue looked past a live front: %d tokens", len(table.live))
	}
}

// A full table refuses a token only while every one in it is live: it ends
// no live token to make room, and takes one as soon as one has ended
func TestAFullTableRefusesRatherThanEndALiveToken(t *testing.T) {
	table, now := clocked(time.Minute, 3, 0)
	first, _ := table.Issue("a")
	*now = now.Add(time.Second)
	second, _ := table.Issue("b")
	third, _ := table.Issue("c")
	if _, ok := table.Issue("d"); ok {
		t.Fatal("a table full of live tokens took another")
	}
	for _, live := range []string{first, second, third} {
		if _, ok := table.Subject(live); !ok {
			t.Fatal("a full table ended a live token")
		}
	}
	*now = now.Add(time.Minute - time.Second) // the first alone has ended
	if _, ok := table.Issue("d"); !ok {
		t.Fatal("a table kept an ended token's place")
	}
	if _, ok := table.Issue("e"); ok {
		t.Fatal("a table took a token past its bound")
	}
	table.End(second)
	if _, ok := table.Issue("e"); !ok {
		t.Fatal("a closed token kept its place")
	}
}

// One subject holds at most its share of the table: past it that subject is
// refused, another taken, and its ended tokens make room again
func TestOneSubjectHoldsItsShare(t *testing.T) {
	table, now := clocked(time.Minute, 8, 2)
	table.Issue("busy")
	*now = now.Add(time.Second)
	kept, _ := table.Issue("busy")
	if _, ok := table.Issue("busy"); ok {
		t.Fatal("a subject past its share was taken")
	}
	if _, ok := table.Issue("quiet"); !ok {
		t.Fatal("another subject was refused")
	}
	*now = now.Add(time.Minute - time.Second)
	if _, ok := table.Issue("busy"); !ok {
		t.Fatal("a subject's ended token kept its share full")
	}
	if _, ok := table.Subject(kept); !ok {
		t.Fatal("the share's live token went with the ended one")
	}
}

// EndSubject closes every token of one subject and no other's
func TestEndSubjectClosesOnlyThatSubjects(t *testing.T) {
	table, _ := clocked(time.Minute, 16, 0)
	var mine []string
	for range 3 {
		token, _ := table.Issue("leaving")
		mine = append(mine, token)
		table.Issue("staying")
	}
	if n := table.EndSubject("leaving"); n != 3 || table.EndSubject("leaving") != 0 || table.EndSubject("nobody") != 0 {
		t.Fatalf("EndSubject closed %d", n)
	}
	for _, token := range mine {
		if _, ok := table.Subject(token); ok {
			t.Fatal("a closed subject's token still names it")
		}
	}
	if len(table.live) != 3 || len(table.held) != 1 || table.held["staying"].n != 3 {
		t.Fatalf("%d tokens of %d subjects left", len(table.live), len(table.held))
	}
}

// A table is used from many goroutines at once: every count agrees after
func TestTableIsSafeAcrossGoroutines(t *testing.T) {
	table := NewTable(time.Hour, 1024, 64)
	done := make(chan int)
	for g := range 8 {
		go func() {
			held := 0
			for i := range 200 {
				token, ok := table.Issue("user-" + strconv.Itoa(g%4))
				if !ok {
					continue
				}
				if _, live := table.Subject(token); !live {
					t.Error("an issued token names nobody")
				}
				if i%2 == 0 {
					table.End(token)
				} else {
					held++
				}
			}
			done <- held
		}()
	}
	total := 0
	for range 8 {
		total += <-done
	}
	if len(table.live) != total || ordered(table) != total {
		t.Fatalf("%d tokens held, %d live, %d in order", total, len(table.live), ordered(table))
	}
}

// A table without a life or a bound is a mistake in the program, refused
// where it is made
func TestATableNeedsALifeAndABound(t *testing.T) {
	for name, make := range map[string]func(){
		"no life": func() { NewTable(0, 8, 0) }, "no bound": func() { NewTable(time.Hour, 0, 0) },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("a table with %s was made", name)
				}
			}()
			make()
		}()
	}
}

// Valid agrees with the standard library's strict decoder on every input
func FuzzValid(f *testing.F) {
	for _, seed := range []string{vector, "", vector + "A", vector[:Len-1] + "9", vector[:Len-1] + "=", strings.Repeat("_", Len)} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, s string) {
		raw, err := base64.RawURLEncoding.Strict().DecodeString(s)
		want := err == nil && len(raw) == Bytes && !strings.ContainsAny(s, "\r\n")
		sum, ok := Hash(s)
		if Valid(s) != want || ok != want {
			t.Fatalf("Valid(%q) = %v, Hash %v, the decoder says %v", s, Valid(s), ok, want)
		}
		if ok && base64.RawURLEncoding.EncodeToString(raw) != s {
			t.Fatalf("%q is hashed and is not what its bytes encode to", s)
		}
		if !ok && sum != [32]byte{} {
			t.Fatal("a refused token has a hash")
		}
	})
}

func BenchmarkTable(b *testing.B) {
	b.Run("subject", func(b *testing.B) {
		table := NewTable(time.Hour, 65536, 4096)
		token, _ := table.Issue("edge-01")
		for b.Loop() {
			table.Subject(token)
		}
	})
	// a full table whose oldest token ends as each new one is asked for
	b.Run("issue at the bound", func(b *testing.B) {
		const max = 65536
		table, now := clocked(max*time.Millisecond, max, 0)
		for i := range max {
			*now = now.Add(time.Millisecond)
			table.Issue(strconv.Itoa(i % 64))
		}
		for b.Loop() {
			*now = now.Add(time.Millisecond)
			if _, ok := table.Issue("u"); !ok {
				b.Fatal("refused")
			}
		}
	})
}
