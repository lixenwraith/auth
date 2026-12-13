package signed

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"math"
	"math/big"
	"strconv"
	"strings"
	"testing"
	"time"
)

// What vif's own signing code wrote, on the key of seed bytes 0 to 31 for a
// holder of seed bytes 0x80 to 0x9f, at 1800000000: a pass, a ticket, two
// proofs, a signable and a passphrase binding. They are vif's wire, and a
// pass a keeper stored before this package must still open.
const (
	vifPassBody   = `{"session":"0123456789abcdef","authority":"A6EHv/POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg=","key":"zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o=","kind":"play","account":"acct:1","name":"ada","term":1,"iat":1800000000,"exp":1800003600}`
	vifPassSig    = "778aba66d3621fc21c30beb9e764780d26f686e41ddec2d4a53c8ff14186e0fba183f310d9f48caf78f7103c39978151a13eed91f0fa379e61466908c4bef301"
	vifPassWire   = `{"body":` + vifPassBody + `,"sig":"d4q6ZtNiH8IcML6552R4DSb2huQd3sLUpTyP8UGG4Puhg/MQ2fSMr3j3EDw5l4FRoT7tkfD6N55hRmkIxL7zAQ=="}`
	vifTicketBody = `{"session":"0123456789abcdef","kind":"play","sub":"addr:192.0.2.1","key":"zRSzf5VulTGU/3+3Oz2B3MVh1hp1OAlLfD4aZD7l86o=","jti":"AAAAAAAAAAAAAAAAAAAAAA","iat":1800000000,"exp":1800000060}`
	vifTicketSig  = "19de3ac35888197ceabab02b7909bfe77b86f13b8f75334cc9685089fcb8b229b04ee8824d25f5fc56f26b1b581ab7683e28c4c9294559fafd4bcb15b5610d0f"
	vifNonce      = "bm9uY2Utbm9uY2Utbm9uY2U"
	vifProof      = "319aafccd1bfcc7530d3ddc8d3d832a15ca846eeb919188ac5f935bd60469975aaf91fca7bb0a2b8fc8e3320c2ac204eac0d4565f4f1c6edf288c1cb75151b08"
	vifProofBound = "f73f7ebd00139930195105d88a8d9c6df32cdc0933212287983a68e368027769e93e9d33f0aeade947bc660d505e3aecc9eb9921ac0511b90cc5bed252e21908"
	vifSignable   = "7669662070726f6f6600016e00020909"
	vifBinding    = "a96f6f44e1e7d26abdd10e3ee0ad5121551622c1626a183ca5c84ba6d7649d48"
	vifAt         = 1800000000
)

func seeded(first byte) ed25519.PrivateKey {
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = first + byte(i)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func public(key ed25519.PrivateKey) ed25519.PublicKey { return key.Public().(ed25519.PublicKey) }

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// pass and ticket are vif's bodies, field for field
type pass struct {
	Session   string `json:"session"`
	Authority []byte `json:"authority"`
	Key       []byte `json:"key"`
	Kind      string `json:"kind"`
	Account   string `json:"account,omitempty"`
	Name      string `json:"name,omitempty"`
	Term      uint64 `json:"term"`
	Issued    int64  `json:"iat"`
	Expires   int64  `json:"exp"`
}

func (p pass) Window() (int64, int64) { return p.Issued, p.Expires }

type ticket struct {
	Session string `json:"session"`
	Kind    string `json:"kind"`
	Subject string `json:"sub"`
	Name    string `json:"name,omitempty"`
	Key     []byte `json:"key,omitempty"`
	ID      string `json:"jti"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

func (k ticket) Window() (int64, int64) { return k.Issued, k.Expires }

// The message, the proofs, the pass and the ticket vif wrote are read here
// bit for bit, and sealing the same bodies writes the same tokens
func TestWhatVifSignedStillVerifies(t *testing.T) {
	authority, holder := seeded(0), seeded(0x80)
	if got := Message("vif proof", []byte("n"), nil, []byte{9, 9}); hex.EncodeToString(got) != vifSignable {
		t.Fatalf("Message = %x", got)
	}
	if sum := sha256.Sum256(Message("vif scram binding", []byte("leaf"), []byte{1, 2, 3})); hex.EncodeToString(sum[:]) != vifBinding {
		t.Fatalf("binding = %x", sum)
	}
	if !Verify(public(holder), unhex(t, vifProof), "vif proof", []byte(vifNonce), nil) ||
		!Verify(public(holder), unhex(t, vifProofBound), "vif proof", []byte(vifNonce), []byte{1, 2, 3}) ||
		!bytes.Equal(Sign(holder, "vif proof", []byte(vifNonce), nil), unhex(t, vifProof)) {
		t.Fatal("vif's proofs are not this package's")
	}
	var stored Token
	if err := json.Unmarshal([]byte(vifPassWire), &stored); err != nil {
		t.Fatal(err)
	}
	var p pass
	passes := &Verifier{Domain: "vif pass", Keys: []ed25519.PublicKey{public(authority)}, Leeway: 30 * time.Second, MaxLife: 24 * time.Hour}
	if err := passes.Open(&stored, &p, time.Unix(vifAt, 0)); err != nil || p.Name != "ada" || !bytes.Equal(p.Key, public(holder)) {
		t.Fatalf("vif's stored pass: %v, %+v", err, p)
	}
	if again, err := Seal(authority, "vif pass", p); err != nil || string(again.Body) != vifPassBody || hex.EncodeToString(again.Sig) != vifPassSig {
		t.Fatalf("the pass sealed again differs: %v", err)
	}
	if wire, _ := json.Marshal(stored); string(wire) != vifPassWire {
		t.Fatalf("the pass marshaled again differs: %s", wire)
	}
	var k ticket
	tickets := &Verifier{Domain: "vif ticket", Keys: []ed25519.PublicKey{public(authority)}, Leeway: 30 * time.Second, MaxLife: time.Minute}
	if err := tickets.Open(&Token{Body: []byte(vifTicketBody), Sig: unhex(t, vifTicketSig)}, &k, time.Unix(vifAt, 0)); err != nil || k.ID == "" {
		t.Fatalf("vif's ticket: %v", err)
	}
}

type claim struct {
	Subject string `json:"sub"`
	ID      string `json:"jti,omitempty"`
	Issued  int64  `json:"iat"`
	Expires int64  `json:"exp"`
}

func (c claim) Window() (int64, int64) { return c.Issued, c.Expires }

var (
	testKey  = seeded(7)
	at       = time.Unix(1_800_000_000, 0)
	verifier = &Verifier{Domain: "test claim", Keys: []ed25519.PublicKey{public(testKey)}, Leeway: 30 * time.Second, MaxLife: time.Hour}
)

func good(t *testing.T) *Token {
	t.Helper()
	tok, err := Seal(testKey, "test claim", claim{Subject: "u", ID: "id-1", Issued: at.Unix(), Expires: at.Unix() + 60})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

// raw is body under the test key's signature, whatever body holds
func raw(body string) *Token {
	return &Token{Body: []byte(body), Sig: ed25519.Sign(testKey, Message("test claim", []byte(body)))}
}

func opens(tok *Token) error {
	var c claim
	return verifier.Open(tok, &c, at)
}

// No statement of one domain reads as another's, and no field runs into the
// next: the domain ends at its zero byte and every field states its length
func TestMessageKeepsDomainsAndFieldsApart(t *testing.T) {
	distinct := map[string]bool{}
	for _, m := range [][]byte{
		Message("ab", []byte("c")), Message("a", []byte("bc")), Message("a", []byte("b"), []byte("c")),
		Message("a", []byte("bc"), nil), Message("a", nil, []byte("bc")), Message("a"), Message("a", nil),
	} {
		distinct[string(m)] = true
	}
	if len(distinct) != 7 {
		t.Fatalf("%d of 7 messages are distinct", len(distinct))
	}
	if err := (&Verifier{Domain: "test other", Keys: verifier.Keys, MaxLife: time.Hour}).Open(good(t), &claim{}, at); !errors.Is(err, ErrSignature) {
		t.Fatalf("a token of another domain: %v", err)
	}
	for _, domain := range []string{"", "a\x00b"} {
		func() {
			defer func() {
				if recover() == nil {
					t.Errorf("domain %q was taken", domain)
				}
			}()
			Message(domain)
		}()
	}
}

// A body is bounded before its signature is checked and its signature is
// checked before it is read: a token of another form is refused as one, and a
// forged one as forged, whatever its body holds
func TestOpenChecksSizeThenSignatureThenBody(t *testing.T) {
	big := raw(`{"sub":"` + strings.Repeat("u", MaxBody) + `","iat":1800000000,"exp":1800000060}`)
	if err := opens(big); !errors.Is(err, ErrForm) {
		t.Fatalf("a signed body past the bound: %v", err)
	}
	for name, tok := range map[string]*Token{
		"nil": nil, "no body": {Sig: make([]byte, 64)}, "short signature": {Body: good(t).Body, Sig: good(t).Sig[:63]},
		"long signature": {Body: good(t).Body, Sig: append(good(t).Sig, 0)},
	} {
		if err := opens(tok); !errors.Is(err, ErrForm) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, body := range map[string]string{"not JSON": "{", "unknown field": `{"sub":"u","admin":true,"iat":1,"exp":2}`, "good": string(good(t).Body)} {
		forged := &Token{Body: []byte(body), Sig: make([]byte, ed25519.SignatureSize)}
		if err := opens(forged); !errors.Is(err, ErrSignature) {
			t.Errorf("a forged token with a %s body: %v", name, err)
		}
	}
	flipped := good(t)
	flipped.Body[8] ^= 1
	if err := opens(flipped); !errors.Is(err, ErrSignature) {
		t.Fatalf("a body changed after signing: %v", err)
	}
}

// A signed body is read strictly: a field this verifier does not know, a
// second document, a value of another type or no object at all is refused
func TestOpenReadsItsBodyStrictly(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field": `{"sub":"u","admin":true,"iat":1800000000,"exp":1800000060}`,
		"two documents": `{"sub":"u","iat":1800000000,"exp":1800000060}{}`,
		"trailing text": `{"sub":"u","iat":1800000000,"exp":1800000060} x`,
		"another type":  `{"sub":1,"iat":1800000000,"exp":1800000060}`,
		"an array":      `[1800000000,1800000060]`,
		"null":          `null`,
	} {
		if err := opens(raw(body)); !errors.Is(err, ErrBody) && !errors.Is(err, ErrLife) {
			t.Errorf("%s: %v", name, err)
		} else if name != "null" && !errors.Is(err, ErrBody) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if err := opens(raw(`{"sub":"u","iat":1800000000,"exp":1800000060}` + "\n")); err != nil {
		t.Fatalf("a body with a trailing line break: %v", err)
	}
}

// A verifier tries each of its keys, the old one through a rotation, and no
// other; without keys, with too many or with one of another size it opens nothing
func TestAVerifierTriesItsKeysAndNoOthers(t *testing.T) {
	old, next := testKey, seeded(9)
	tok := good(t)
	open := func(keys ...ed25519.PublicKey) error {
		return (&Verifier{Domain: "test claim", Keys: keys, Leeway: time.Second, MaxLife: time.Hour}).Open(tok, &claim{}, at)
	}
	if err := open(public(next), public(old)); err != nil {
		t.Fatalf("through a rotation: %v", err)
	}
	if err := open(public(next)); !errors.Is(err, ErrSignature) {
		t.Fatalf("after the old key went: %v", err)
	}
	if err := open(); !errors.Is(err, ErrKeys) {
		t.Fatalf("no keys: %v", err)
	}
	five := []ed25519.PublicKey{public(next), public(next), public(next), public(next), public(old)}
	if err := open(five...); !errors.Is(err, ErrKeys) {
		t.Fatalf("five keys: %v", err)
	}
	if err := open(public(old)[:31], nil, make([]byte, 33)); !errors.Is(err, ErrSignature) {
		t.Fatalf("keys of another size: %v", err)
	}
	if Verify(public(old)[:31], tok.Sig, "test claim", tok.Body) || Sign(old[:63], "test claim") != nil {
		t.Fatal("a key of another size signed or verified")
	}
}

// A verifier's domain may come from a setting, so one Message would panic on
// opens and verifies nothing: the mistake is its keeper's to read, not a
// crash the first token sets off
func TestOpenAndVerifyRefuseADomainMessagePanicsOn(t *testing.T) {
	tok := good(t)
	for _, domain := range []string{"", "a\x00b"} {
		v := &Verifier{Domain: domain, Keys: verifier.Keys, MaxLife: time.Hour}
		if err := v.Open(tok, &claim{}, at); !errors.Is(err, ErrKeys) {
			t.Errorf("Open under the domain %q: %v", domain, err)
		}
		if Verify(public(testKey), tok.Sig, domain, tok.Body) {
			t.Errorf("Verify under the domain %q", domain)
		}
	}
}

// Validate names what Open would meet only at a token: no domain, no key or
// too many, a key of another size, a window that is negative, too short or
// not whole seconds
func TestValidateNamesWhatAVerifierLacks(t *testing.T) {
	key := public(testKey)
	least := Verifier{Domain: "test claim", Keys: []ed25519.PublicKey{key}, MaxLife: time.Second}
	for name, v := range map[string]*Verifier{"the test verifier": verifier, "no leeway and a second of life": &least} {
		if err := v.Validate(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, tc := range map[string]struct {
		change func(*Verifier)
		want   error
		field  string
	}{
		"no domain":                 {func(v *Verifier) { v.Domain = "" }, ErrKeys, "Domain"},
		"a zero byte in the domain": {func(v *Verifier) { v.Domain = "a\x00b" }, ErrKeys, "Domain"},
		"no keys":                   {func(v *Verifier) { v.Keys = nil }, ErrKeys, "Keys holds 0"},
		"five keys":                 {func(v *Verifier) { v.Keys = []ed25519.PublicKey{key, key, key, key, key} }, ErrKeys, "Keys holds 5"},
		"a short key":               {func(v *Verifier) { v.Keys = []ed25519.PublicKey{key, key[:31]} }, ErrKeys, "Keys[1]"},
		"a nil key":                 {func(v *Verifier) { v.Keys = []ed25519.PublicKey{nil} }, ErrKeys, "Keys[0]"},
		"a negative leeway":         {func(v *Verifier) { v.Leeway = -time.Second }, ErrWindows, "Leeway"},
		"a fraction of leeway":      {func(v *Verifier) { v.Leeway = 1500 * time.Millisecond }, ErrWindows, "Leeway"},
		"no longest life":           {func(v *Verifier) { v.MaxLife = 0 }, ErrWindows, "MaxLife"},
		"a life under a second":     {func(v *Verifier) { v.MaxLife = 999 * time.Millisecond }, ErrWindows, "MaxLife"},
		"a fraction of life":        {func(v *Verifier) { v.MaxLife = 1500 * time.Millisecond }, ErrWindows, "MaxLife"},
	} {
		v := least
		tc.change(&v)
		if err := v.Validate(); !errors.Is(err, tc.want) || !strings.Contains(err.Error(), ": "+tc.field) {
			t.Errorf("%s: %v, want %v naming %s", name, err, tc.want, tc.field)
		}
	}
	if err := (*Verifier)(nil).Validate(); !errors.Is(err, ErrKeys) {
		t.Errorf("no verifier: %v", err)
	}
}

// A token is good from its issue to its expiry, the leeway either way, and
// only for a life the verifier takes: one from the future is as refused as a
// stale one, and one that outlives MaxLife whoever signed it
func TestATokenIsGoodWithinItsWindow(t *testing.T) {
	now := at.Unix()
	for _, tc := range []struct {
		name            string
		issued, expires int64
		want            error
	}{
		{"in its window", now - 10, now + 10, nil},
		{"issued now", now, now + 60, nil},
		{"at its expiry", now - 60, now, nil},
		{"within the leeway after", now - 60, now - 30, nil},
		{"past the leeway after", now - 60, now - 31, ErrExpired},
		{"within the leeway before", now + 30, now + 90, nil},
		{"past the leeway before", now + 31, now + 91, ErrEarly},
		{"no life", now, now, ErrLife},
		{"a negative life", now, now - 1, ErrLife},
		{"the longest life", now - 1800, now + 1800, nil},
		{"a second too long", now - 1800, now + 1801, ErrLife},
		{"before 1970", -1, now + 10, ErrLife},
		{"a life that overflows", math.MinInt64, now + 10, ErrLife},
		{"an expiry that overflows", now, math.MaxInt64, ErrLife},
	} {
		if err := verifier.Fresh(claim{Issued: tc.issued, Expires: tc.expires}, at); !errors.Is(err, tc.want) || (tc.want == nil) != (err == nil) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if err := (&Verifier{Domain: "test claim", Keys: verifier.Keys}).Open(good(t), &claim{}, at); !errors.Is(err, ErrLife) {
		t.Fatalf("a verifier without a MaxLife: %v", err)
	}
	stale, _ := Seal(testKey, "test claim", claim{Subject: "u", Issued: now - 600, Expires: now - 300})
	if err := opens(stale); !errors.Is(err, ErrExpired) {
		t.Fatalf("Open took a stale token: %v", err)
	}
}

// Seal signs nothing Open would refuse for its form: no key, no life, a body
// past the bound
func TestSealRefusesWhatNoVerifierTakes(t *testing.T) {
	if _, err := Seal(testKey[:10], "test claim", claim{Issued: 1, Expires: 2}); !errors.Is(err, ErrKeys) {
		t.Errorf("a short key: %v", err)
	}
	if _, err := Seal(testKey, "test claim", claim{Issued: 2, Expires: 2}); !errors.Is(err, ErrLife) {
		t.Errorf("no life: %v", err)
	}
	if _, err := Seal(testKey, "test claim", claim{Subject: strings.Repeat("u", MaxBody), Issued: 1, Expires: 2}); !errors.Is(err, ErrForm) {
		t.Errorf("a body past the bound: %v", err)
	}
}

func spend(s *Spent, id string, expires int64, now time.Time) bool {
	return s.Spend(id, claim{Expires: expires}, now)
}

// A token is spent once: its id is refused from then until its token can no
// longer verify, and held no longer
func TestATokenIsSpentOnceAndHeldUntilItEnds(t *testing.T) {
	s := verifier.NewSpent(8) // 30 s of leeway
	exp := at.Unix() + 60
	if !spend(s, "a", exp, at) || spend(s, "a", exp, at) || spend(s, "", exp, at) {
		t.Fatal("an id was not spent once, or an empty one was taken")
	}
	if spend(s, "a", exp, at.Add(89*time.Second)) || spend(s, "a", exp, at.Add(90*time.Second)) || len(s.ids) != 1 {
		t.Fatal("a spent id was fresh again while its token verified")
	}
	if spend(s, "b", exp, at.Add(91*time.Second)) {
		t.Fatal("a token was spent after it ended")
	}
	if len(s.ids) != 0 || len(s.ends) != 0 {
		t.Fatalf("an ended id was kept: %d ids, %d ends", len(s.ids), len(s.ends))
	}
}

// A full set refuses a fresh id rather than forget a spent one, and takes
// one again as soon as one it holds has ended
func TestAFullSpentSetRefusesFreshIds(t *testing.T) {
	s := verifier.NewSpent(2)
	exp := at.Unix() + 60
	if !spend(s, "a", exp, at) || !spend(s, "b", exp+10, at) {
		t.Fatal("a set with room refused")
	}
	if spend(s, "c", exp, at) || spend(s, "c", exp+600, at.Add(90*time.Second)) {
		t.Fatal("a full set took a third id")
	}
	if spend(s, "a", exp, at) || spend(s, "b", exp+10, at) {
		t.Fatal("a full set forgot an id")
	}
	if !spend(s, "c", exp+600, at.Add(91*time.Second)) || spend(s, "d", exp+600, at.Add(91*time.Second)) {
		t.Fatal("the room of one ended id was not one id's")
	}
}

// A spent set without a bound is a mistake in the program, refused where it
// is made
func TestASpentSetNeedsABound(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("a spent set without a bound was made")
		}
	}()
	verifier.NewSpent(0)
}

// The set's clock never runs back: a token that ended by the latest time it
// has seen stays ended when the wall clock is stepped back
func TestSpentClockNeverRunsBack(t *testing.T) {
	s := verifier.NewSpent(8)
	exp := at.Unix() + 60
	spend(s, "later", exp+7200, at.Add(2*time.Hour))
	if spend(s, "replayed", exp, at) {
		t.Fatal("a token that had ended was spent after the clock stepped back")
	}
}

// Spending at the bound costs what spending into an empty set does: no sweep
func BenchmarkSpend(b *testing.B) {
	for _, held := range []int{0, 4095} {
		b.Run(strconv.Itoa(held)+" held", func(b *testing.B) {
			s := verifier.NewSpent(4096)
			for i := range held {
				spend(s, strconv.Itoa(i), at.Unix()+60, at)
			}
			body := claim{Expires: at.Unix() + 60}
			for b.Loop() {
				s.Spend("fresh", body, at)
				delete(s.ids, "fresh")
				s.ends = s.ends[:held]
			}
		})
	}
}

// No bytes open as a token unless the test key signed them, within the
// bound and the window, and none panic
func FuzzOpen(f *testing.F) {
	tok, _ := Seal(testKey, "test claim", claim{Subject: "u", ID: "id-1", Issued: at.Unix(), Expires: at.Unix() + 60})
	f.Add([]byte(tok.Body), tok.Sig)
	f.Add([]byte(`{"sub":"u","iat":1800000000,"exp":1800000060,"x":1}`), tok.Sig)
	f.Add([]byte(vifPassBody), make([]byte, 64))
	f.Add([]byte{}, []byte{})
	f.Fuzz(func(t *testing.T, body, sig []byte) {
		var c claim
		err := verifier.Open(&Token{Body: body, Sig: sig}, &c, at)
		signedByKey := len(sig) == 64 && ed25519.Verify(public(testKey), Message("test claim", body), sig)
		if err == nil && (!signedByKey || len(body) > MaxBody || c.Expires+30 < at.Unix() || c.Issued-30 > at.Unix() || c.Expires-c.Issued > 3600) {
			t.Fatalf("opened %q", body)
		}
		// whatever the key signed must be judged, never mistaken for a forgery
		if signedByKey && len(body) > 0 && len(body) <= MaxBody && errors.Is(err, ErrSignature) {
			t.Fatalf("a signed body was called forged: %q", body)
		}
		var wire Token
		if json.Unmarshal(body, &wire) == nil {
			_ = verifier.Open(&wire, &c, at)
		}
	})
}

// A message parses back to the domain and the fields it was made of, so two
// lists of fields never make one message
func FuzzMessage(f *testing.F) {
	f.Add("vif proof", []byte("n"), []byte{}, []byte{9, 9})
	f.Add("a", []byte{}, []byte{}, []byte{})
	f.Fuzz(func(t *testing.T, domain string, a, b, c []byte) {
		if domain == "" || strings.IndexByte(domain, 0) >= 0 {
			return
		}
		rest, ok := bytes.CutPrefix(Message(domain, a, b, c), append([]byte(domain), 0))
		if !ok {
			t.Fatal("no domain")
		}
		for _, want := range [][]byte{a, b, c} {
			n, used := binary.Uvarint(rest)
			if used <= 0 || uint64(len(rest)-used) < n || !bytes.Equal(rest[used:used+int(n)], want) {
				t.Fatalf("field %q lost", want)
			}
			rest = rest[used+int(n):]
		}
		if len(rest) != 0 {
			t.Fatal("bytes after the last field")
		}
	})
}

// The window's arithmetic agrees with the same rules in unbounded integers
func FuzzFresh(f *testing.F) {
	f.Add(int64(1800000000), int64(1800000060), int64(1800000000))
	f.Add(int64(math.MinInt64), int64(math.MaxInt64), int64(0))
	f.Add(int64(math.MaxInt64-1), int64(math.MaxInt64), int64(math.MaxInt64))
	f.Fuzz(func(t *testing.T, issued, expires, now int64) {
		got := verifier.Fresh(claim{Issued: issued, Expires: expires}, time.Unix(now, 0))
		i, e, n := big.NewInt(issued), big.NewInt(expires), big.NewInt(now)
		life := new(big.Int).Sub(e, i)
		good := i.Sign() >= 0 && life.Sign() > 0 && life.Cmp(big.NewInt(3600)) <= 0 &&
			new(big.Int).Sub(i, big.NewInt(30)).Cmp(n) <= 0 && new(big.Int).Sub(n, big.NewInt(30)).Cmp(e) <= 0
		if good != (got == nil) {
			t.Fatalf("Fresh(%d, %d) at %d = %v", issued, expires, now, got)
		}
	})
}
