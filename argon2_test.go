package auth

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"reflect"
	"runtime"
	"runtime/debug"
	"slices"
	"strings"
	"sync"
	"testing"

	"golang.org/x/crypto/argon2"
)

func TestHashPasswordEncoding(t *testing.T) {
	const pw = "testPassword123"
	hash, err := HashPassword(pw)
	noErr(t, err, "HashPassword")

	parts := strings.Split(hash, "$")
	eq(t, len(parts), 6, "field count")
	eq(t, parts[0], "", "leading field")
	eq(t, parts[1], "argon2id", "algorithm")
	eq(t, parts[2], fmt.Sprintf("v=%d", argon2.Version), "version")
	eq(t, parts[3], fmt.Sprintf("m=%d,t=%d,p=%d", DefaultArgonMemory, DefaultArgonTime, DefaultArgonThreads), "parameters")

	salt, err := base64.RawStdEncoding.DecodeString(parts[4])
	noErr(t, err, "salt decode")
	eq(t, len(salt), DefaultArgonSaltLen, "salt length")

	digest, err := base64.RawStdEncoding.DecodeString(parts[5])
	noErr(t, err, "digest decode")
	eq(t, len(digest), DefaultArgonKeyLen, "digest length")

	// the encoded digest must be reproducible from the encoded material
	want := argon2.IDKey([]byte(pw), salt, DefaultArgonTime, DefaultArgonMemory, DefaultArgonThreads, DefaultArgonKeyLen)
	eqBytes(t, digest, want, "digest")

	isTrue(t, len(hash) <= MaxPHCHashLen, "default encoding within MaxPHCHashLen")
	noErr(t, ValidatePHCHashFormat(hash), "self-validation")
}

func TestHashPasswordSaltUniqueness(t *testing.T) {
	seen := make(map[string]struct{}, 64)
	for range 64 {
		h, err := HashPassword("testPassword123", cheapArgon...)
		noErr(t, err, "HashPassword")
		salt := strings.Split(h, "$")[4]
		if _, dup := seen[salt]; dup {
			t.Fatalf("duplicate salt: %s", salt)
		}
		seen[salt] = struct{}{}
	}
}

func TestVerifyPassword(t *testing.T) {
	const pw = "testPassword123"
	hash, err := HashPassword(pw, cheapArgon...)
	noErr(t, err, "HashPassword")

	noErr(t, VerifyPassword(pw, hash), "correct password")
	noErr(t, VerifyPassword(pw, hash), "repeat verification")

	for _, wrong := range []string{"wrongPassword", "", pw + "\x00", pw + " ", strings.ToUpper(pw)} {
		errIs(t, VerifyPassword(wrong, hash), ErrInvalidCredentials, fmt.Sprintf("password %q", wrong))
	}

	// verification has no minimum length: legacy hashes must stay verifiable
	weak := phcFor("short", []byte("0123456789abcdef"), DefaultArgonKeyLen)
	noErr(t, VerifyPassword("short", weak), "sub-minimum password verifies")
}

func TestPasswordLengthBounds(t *testing.T) {
	_, err := HashPassword("")
	errIs(t, err, ErrWeakPassword, "empty")
	_, err = HashPassword("1234567")
	errIs(t, err, ErrWeakPassword, "seven bytes")

	h8, err := HashPassword("12345678", cheapArgon...)
	noErr(t, err, "eight bytes")
	noErr(t, VerifyPassword("12345678", h8), "verify eight bytes")

	// the minimum is measured in bytes, not runes
	const multibyte = "ünïcödé"
	eq(t, len([]rune(multibyte)), 7, "rune count")
	eq(t, len(multibyte), 11, "byte count")
	hm, err := HashPassword(multibyte, cheapArgon...)
	noErr(t, err, "multibyte password")
	noErr(t, VerifyPassword(multibyte, hm), "verify multibyte")

	maxPw := strings.Repeat("a", MaxPasswordLen)
	hMax, err := HashPassword(maxPw, cheapArgon...)
	noErr(t, err, "maximum length")
	noErr(t, VerifyPassword(maxPw, hMax), "verify maximum length")

	_, err = HashPassword(maxPw+"a", cheapArgon...)
	errIs(t, err, ErrPasswordTooLong, "over maximum")
	// rejected before the KDF runs
	errIs(t, VerifyPassword(maxPw+"a", hMax), ErrPasswordTooLong, "verify over maximum")
}

func TestHashPasswordOptions(t *testing.T) {
	const pw = "testPassword123"

	h, err := HashPassword(pw, WithTime(2), WithMemory(16*1024), WithThreads(2))
	noErr(t, err, "custom parameters")
	eq(t, strings.Split(h, "$")[3], "m=16384,t=2,p=2", "encoded parameters")
	noErr(t, VerifyPassword(pw, h), "verify custom parameters")

	// zero values are discarded by the option guards
	h, err = HashPassword(pw, WithMemory(testArgonMemory), WithTime(0), WithThreads(0))
	noErr(t, err, "zero-valued options")
	eq(t, strings.Split(h, "$")[3],
		fmt.Sprintf("m=%d,t=%d,p=%d", testArgonMemory, DefaultArgonTime, DefaultArgonThreads),
		"defaults retained")

	// the last option wins
	h, err = HashPassword(pw, WithMemory(64*1024), WithMemory(testArgonMemory), WithTime(1), WithThreads(1))
	noErr(t, err, "repeated option")
	eq(t, strings.Split(h, "$")[3], fmt.Sprintf("m=%d,t=1,p=1", testArgonMemory), "last option applied")
}

// WithCost spends a settings file's cost as given and refuses a zero field,
// which WithTime, WithMemory and WithThreads would turn into the default
func TestWithCostRefusesAZeroField(t *testing.T) {
	const pw = "testPassword123"
	cost := Cost{Time: 2, Memory: 16, Threads: 2}
	h, err := HashPassword(pw, WithCost(cost))
	noErr(t, err, "a whole cost")
	eq(t, strings.Split(h, "$")[3], "m=16,t=2,p=2", "the cost spent on a hash")
	cred, err := NewCredential("u", pw, WithCost(cost))
	noErr(t, err, "a whole cost")
	eq(t, cred.Cost(), cost, "the cost spent on a credential")

	for field, zeroed := range map[string]Cost{"time": {0, 16, 2}, "memory": {2, 0, 2}, "threads": {2, 16, 0}} {
		_, err := HashPassword(pw, WithCost(zeroed))
		errIs(t, err, ErrArgonInvalidParams, "a hash without "+field)
		isTrue(t, strings.Contains(err.Error(), ": "+field), "the field named: "+err.Error())
		_, err = NewCredential("u", pw, WithCost(zeroed))
		errIs(t, err, ErrSCRAMZeroParams, "a credential without "+field)
		isTrue(t, strings.Contains(err.Error(), ": "+field), "the field named: "+err.Error())
	}
}

// A floor is time and memory: lanes change no work, so a cost of fewer lanes
// is no cheaper
func TestAtLeastComparesTimeAndMemoryAlone(t *testing.T) {
	floor := DefaultCost()
	for _, tc := range []struct {
		cost Cost
		want bool
	}{
		{floor, true},
		{Cost{floor.Time, floor.Memory, 1}, true},
		{Cost{floor.Time + 1, 2 * floor.Memory, 1}, true},
		{Cost{floor.Time - 1, 2 * floor.Memory, floor.Threads}, false},
		{Cost{floor.Time + 1, floor.Memory - 1, floor.Threads}, false},
	} {
		eq(t, tc.cost.AtLeast(floor), tc.want, fmt.Sprintf("%+v at least the default", tc.cost))
	}
}

// A settings file fills a cost under time, memory and threads, in JSON and in
// TOML alike: under another key a field stays zero, or the default behind it
func TestCostKeysAreTimeMemoryAndThreads(t *testing.T) {
	raw, err := json.Marshal(DefaultCost())
	noErr(t, err, "marshal")
	eq(t, string(raw), `{"time":3,"memory":65536,"threads":4}`, "the default cost as JSON")
	typ := reflect.TypeFor[Cost]()
	for i := range typ.NumField() {
		field := typ.Field(i)
		eq(t, field.Tag.Get("toml"), field.Tag.Get("json"), field.Name+"'s toml key")
	}
}

func TestVerifyPasswordNonStandardDigestLength(t *testing.T) {
	// Records produced elsewhere may encode digests other than 32 bytes;
	// verification must derive at the encoded length.
	const pw = "testPassword123"
	salt := []byte("0123456789abcdef0123")

	for _, keyLen := range []uint32{16, 20, 32, MaxArgonKeyLen} {
		ctx := fmt.Sprintf("keyLen=%d", keyLen)
		h := phcFor(pw, salt, keyLen)
		noErr(t, ValidatePHCHashFormat(h), "format "+ctx)
		noErr(t, VerifyPassword(pw, h), "verify "+ctx)
		errIs(t, VerifyPassword("wrongPassword", h), ErrInvalidCredentials, "wrong password "+ctx)
	}
}

func TestValidatePHCHashFormat(t *testing.T) {
	ver := fmt.Sprintf("v=%d", argon2.Version)
	const params = "m=65536,t=3,p=4"
	okSalt, okDigest := rawB64(16), rawB64(32)

	build := func(alg, version, prm, salt, digest string) string {
		return "$" + alg + "$" + version + "$" + prm + "$" + salt + "$" + digest
	}
	std := func(prm, salt, digest string) string { return build("argon2id", ver, prm, salt, digest) }

	generated, err := HashPassword("testPassword123", cheapArgon...)
	noErr(t, err, "HashPassword")

	// largest structurally valid record: proves MaxPHCHashLen never binds
	maxRecord := std("m=4194304,t=1000,p=255", rawB64(MaxArgonSaltLen), rawB64(MaxArgonKeyLen))
	isTrue(t, len(maxRecord) <= MaxPHCHashLen, "maximum record within length cap")

	cases := []struct {
		name string
		hash string
		want error
	}{
		{"generated", generated, nil},
		{"minimal", std(params, okSalt, okDigest), nil},
		{"maximum record", maxRecord, nil},

		{"empty", "", ErrPHCInvalidFormat},
		{"plaintext", "plaintext", ErrPHCInvalidFormat},
		{"missing leading separator", "argon2id$" + ver + "$" + params + "$" + okSalt + "$" + okDigest, ErrPHCInvalidFormat},
		{"leading garbage", "x" + std(params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"leading space", " " + std(params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"too few fields", "$argon2id$" + ver + "$" + params, ErrPHCInvalidFormat},
		{"too many fields", std(params, okSalt, okDigest) + "$extra", ErrPHCInvalidFormat},
		{"over length cap", strings.Repeat("A", MaxPHCHashLen+1), ErrPHCInvalidFormat},

		{"algorithm bcrypt", build("bcrypt", ver, params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"algorithm argon2i", build("argon2i", ver, params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"algorithm argon2d", build("argon2d", ver, params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"algorithm case", build("ARGON2ID", ver, params, okSalt, okDigest), ErrPHCInvalidFormat},

		{"version empty", build("argon2id", "", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version malformed", build("argon2id", "version=19", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version unnamed", build("argon2id", "19", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version leading zero", build("argon2id", "v=019", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version negative", build("argon2id", "v=-19", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version too low", build("argon2id", "v=18", params, okSalt, okDigest), ErrPHCInvalidFormat},
		{"version too high", build("argon2id", "v=20", params, okSalt, okDigest), ErrPHCInvalidFormat},

		{"parameters empty", std("", okSalt, okDigest), ErrPHCInvalidFormat},
		{"memory unnamed", std("65536,t=3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"time unnamed", std("m=65536,3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"threads unnamed", std("m=65536,t=3,4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"parameters reordered", std("t=3,m=65536,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"parameters spaced", std("m=65536, t=3, p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"parameters trailing", std("m=65536,t=3,p=4,x=1", okSalt, okDigest), ErrPHCInvalidFormat},
		{"parameters negative", std("m=-1,t=3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"parameters overflow", std("m=99999999999999999999,t=3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"zero time", std("m=65536,t=0,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"zero memory", std("m=0,t=3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"zero threads", std("m=65536,t=3,p=0", okSalt, okDigest), ErrPHCInvalidFormat},
		{"memory at cap", std("m=4194304,t=3,p=4", okSalt, okDigest), nil},
		{"memory over cap", std("m=4194305,t=3,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"time at cap", std("m=65536,t=1000,p=4", okSalt, okDigest), nil},
		{"time over cap", std("m=65536,t=1001,p=4", okSalt, okDigest), ErrPHCInvalidFormat},
		{"threads at cap", std("m=65536,t=3,p=255", okSalt, okDigest), nil},
		{"threads overflow", std("m=65536,t=3,p=256", okSalt, okDigest), ErrPHCInvalidFormat},

		{"salt not base64", std(params, "!!!invalid!!!", okDigest), ErrPHCInvalidSalt},
		{"salt padded", std(params, base64.StdEncoding.EncodeToString(make([]byte, 10)), okDigest), ErrPHCInvalidSalt},
		{"salt url alphabet", std(params, "abc-def_ghijklmn", okDigest), ErrPHCInvalidSalt},
		{"salt empty", std(params, "", okDigest), ErrPHCInvalidSalt},
		{"salt too short", std(params, rawB64(7), okDigest), ErrPHCInvalidSalt},
		{"salt minimum", std(params, rawB64(8), okDigest), nil},
		{"salt at cap", std(params, rawB64(MaxArgonSaltLen), okDigest), nil},
		{"salt over cap", std(params, rawB64(MaxArgonSaltLen+1), okDigest), ErrPHCInvalidSalt},

		{"digest not base64", std(params, okSalt, "!!!invalid!!!"), ErrPHCInvalidHash},
		{"digest empty", std(params, okSalt, ""), ErrPHCInvalidHash},
		{"digest too short", std(params, okSalt, rawB64(15)), ErrPHCInvalidHash},
		{"digest minimum", std(params, okSalt, rawB64(16)), nil},
		{"digest at cap", std(params, okSalt, rawB64(MaxArgonKeyLen)), nil},
		{"digest over cap", std(params, okSalt, rawB64(MaxArgonKeyLen+1)), ErrPHCInvalidHash},

		// one record has one spelling: no bits past the last byte, no whitespace
		{"digest with trailing bits", std(params, okSalt, okDigest[:len(okDigest)-1]+"B"), ErrPHCInvalidHash},
		{"digest with newline", std(params, okSalt, okDigest[:20]+"\n"+okDigest[20:]), ErrPHCInvalidHash},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := ValidatePHCHashFormat(tc.hash)
			if tc.want == nil {
				noErr(t, err, tc.name)
				return
			}
			errIs(t, err, tc.want, tc.name)
		})
	}
}

func TestVerifyPasswordMalformedNoPanic(t *testing.T) {
	for _, h := range []string{
		"", "$", "$$$$$", "$argon2id$", strings.Repeat("$", 1000),
		"$argon2id$v=19$m=65536,t=0,p=4$" + rawB64(16) + "$" + rawB64(32),
		"$argon2id$v=19$m=65536,t=3,p=0$" + rawB64(16) + "$" + rawB64(32),
		"$argon2id$v=19$garbage$" + rawB64(16) + "$" + rawB64(32),
		"$argon2id$v=19$m=65536,t=3,p=4$$",
		"$argon2id$v=19$m=99999999999999999999,t=3,p=4$" + rawB64(16) + "$" + rawB64(32),
	} {
		hasErr(t, VerifyPassword("whatever", h), fmt.Sprintf("hash %q", h))
	}
}

func TestMigrateFromPHC(t *testing.T) {
	const user, pw = "migrationUser", "testPassword123"
	phcHash, err := HashPassword(pw, cheapArgon...)
	noErr(t, err, "HashPassword")

	cred, err := MigrateFromPHC(user, pw, phcHash)
	noErr(t, err, "MigrateFromPHC")
	eq(t, cred.Username, user, "username")
	eq(t, cred.ArgonTime, uint32(testArgonTime), "time")
	eq(t, cred.ArgonMemory, uint32(testArgonMemory), "memory")
	eq(t, cred.ArgonThreads, uint8(testArgonThreads), "threads")
	eq(t, len(cred.StoredKey), sha256.Size, "stored key length")
	eq(t, len(cred.ServerKey), sha256.Size, "server key length")

	salt, err := base64.RawStdEncoding.DecodeString(strings.Split(phcHash, "$")[4])
	noErr(t, err, "salt decode")
	eqBytes(t, cred.Salt, salt, "salt carried over")

	// migration must agree with direct derivation over the same material
	direct, err := DeriveCredential(user, pw, cred.Salt, cred.ArgonTime, cred.ArgonMemory, cred.ArgonThreads)
	noErr(t, err, "DeriveCredential")
	eqBytes(t, cred.StoredKey, direct.StoredKey, "stored key")
	eqBytes(t, cred.ServerKey, direct.ServerKey, "server key")

	// keys are derived from the salted password, not copies of it
	salted, err := base64.RawStdEncoding.DecodeString(strings.Split(phcHash, "$")[5])
	noErr(t, err, "digest decode")
	want := sha256.Sum256(computeHMAC(salted, []byte("Client Key")))
	eqBytes(t, cred.StoredKey, want[:], "stored key derivation")
	eqBytes(t, cred.ServerKey, computeHMAC(salted, []byte("Server Key")), "server key derivation")
	if bytes.Equal(cred.StoredKey, salted) || bytes.Equal(cred.ServerKey, salted) {
		t.Fatal("credential exposes the salted password")
	}

	_, err = MigrateFromPHC(user, "wrongPassword", phcHash)
	errIs(t, err, ErrInvalidCredentials, "wrong password")
	_, err = MigrateFromPHC(user, pw, "$invalid$format")
	errIs(t, err, ErrPHCInvalidFormat, "malformed record")
	_, err = MigrateFromPHC(user, strings.Repeat("a", MaxPasswordLen+1), phcHash)
	errIs(t, err, ErrPasswordTooLong, "oversized password")
}

func TestMigrateFromPHCShortSalt(t *testing.T) {
	const pw = "testPassword123"
	for _, keyLen := range []uint32{20, DefaultArgonKeyLen} {
		cred, err := MigrateFromPHC("u", pw, phcFor(pw, []byte("12345678"), keyLen))
		errIs(t, err, ErrSCRAMSaltTooShort, "short migration salt")
		if cred != nil {
			t.Fatal("invalid credential returned")
		}
	}
}

// A KDF runs no more derivations at once than its bound, each in memory of its
// own: every goroutine gets the answer for its own password, and no more memory
// is left than the bound
func TestAKDFKeepsItsBoundAcrossGoroutines(t *testing.T) {
	const pw, bound = "testPassword123", 2
	k := NewKDF(bound)
	hash, err := k.HashPassword(pw, cheapArgon...)
	noErr(t, err, "HashPassword")

	const n = 16
	errs := make(chan error, 2*n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if err := k.VerifyPassword(pw, hash); err != nil {
				errs <- err
			}
			local := fmt.Sprintf("password-%04d", i)
			h, err := k.HashPassword(local, cheapArgon...)
			if err == nil {
				err = VerifyPassword(local, h)
			}
			if err != nil {
				errs <- err
			}
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Errorf("concurrent operation: %v", err)
	}
	isTrue(t, len(k.idle) <= bound, fmt.Sprintf("%d memories of a KDF of %d", len(k.idle), bound))
}

// Every method of a KDF derives on it, and never on the one the functions share,
// which has no bound: a server's four at once would be as many as log in. Every
// function, and a client given no KDF, derives on the shared one.
func TestEachDerivationRunsOnItsKDF(t *testing.T) {
	const pw = "testPassword123"
	salt := make([]byte, DefaultArgonSaltLen)
	record := phcFor(pw, salt, DefaultArgonKeyLen)
	short := phcFor(pw, salt, 16) // migrating it derives twice
	for name, on := range map[string]struct {
		kdf    func(k *KDF) error
		shared func() error
	}{
		"HashPassword": {
			func(k *KDF) error { _, err := k.HashPassword(pw, cheapArgon...); return err },
			func() error { _, err := HashPassword(pw, cheapArgon...); return err }},
		"VerifyPassword": {
			func(k *KDF) error { return k.VerifyPassword(pw, record) },
			func() error { return VerifyPassword(pw, record) }},
		"MigrateFromPHC": {
			func(k *KDF) error { _, err := k.MigrateFromPHC("u", pw, short); return err },
			func() error { _, err := MigrateFromPHC("u", pw, short); return err }},
		"NewCredential": {
			func(k *KDF) error { _, err := k.NewCredential("u", pw, cheapArgon...); return err },
			func() error { _, err := NewCredential("u", pw, cheapArgon...); return err }},
		"DeriveCredential": {
			func(k *KDF) error { _, err := k.DeriveCredential("u", pw, salt, 1, 8, 1); return err },
			func() error { _, err := DeriveCredential("u", pw, salt, 1, 8, 1); return err }},
		"a client": {
			func(k *KDF) error {
				return challengedAt(t, NewScramClient("u", pw, WithMinArgonCost(1, 8), WithKDF(k), WithKDF(nil)), Cost{1, 8, 1})
			},
			func() error {
				return challengedAt(t, NewScramClient("u", pw, WithMinArgonCost(1, 8)), Cost{1, 8, 1})
			}},
	} {
		k := NewKDF(1)
		shared.idle = nil
		noErr(t, on.kdf(k), name)
		eq(t, len(k.idle), 1, name+": memory left on the KDF given")
		eq(t, len(shared.idle), 0, name+": memory left on the shared one")
		noErr(t, on.shared(), name)
		eq(t, len(shared.idle), 1, name+": memory left on the shared one by the function")
	}
}

// A derivation runs in idle memory of its size, whatever its lanes, leaves nothing
// of a password there, and loses it to a collection. Another cost's is left
// alone: a cheap derivation would hold a costly one's.
func TestAKDFUsesItsMemoryAgainUntilACollection(t *testing.T) {
	runtime.GC() // ends a cycle under way
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	k := NewKDF(2)
	derive := func(memory uint32, threads uint8) {
		_, err := k.HashPassword("testPassword123", WithCost(Cost{Time: 1, Memory: memory, Threads: threads}))
		noErr(t, err, "HashPassword")
	}
	func() {
		derive(128, 1)
		taken := k.take(len(*k.idle[0].Value())) // as another derivation holds it meanwhile
		derive(128, 1)
		isTrue(t, taken != nil && k.idle[0].Value() != taken, "two at once have memory each")
		derive(64, 1)
		eq(t, len(k.idle), 2, "memories idle after a cheaper derivation, which makes its own")
		derive(128, 3)
		eq(t, len(k.idle), 2, "memories idle after one of the first's size, which uses it again")
		for _, kept := range k.idle {
			for _, block := range *kept.Value() {
				isTrue(t, !slices.ContainsFunc(block[:], func(word uint64) bool { return word != 0 }), "a derivation leaves zeros")
			}
		}
	}()
	runtime.GC()
	for _, kept := range k.idle {
		isTrue(t, kept.Value() == nil, "idle memory is collected")
	}
	derive(128, 1)
	eq(t, len(k.idle), 1, "memories known after what was collected is forgotten")
}

// A KDF without a bound asked for is a mistake in the program, refused where
// it is made
func TestAKDFNeedsABound(t *testing.T) {
	defer func() { isTrue(t, recover() != nil, "NewKDF(0) panics") }()
	NewKDF(0)
}

func FuzzParsePHC(f *testing.F) {
	h, err := HashPassword("testPassword123", cheapArgon...)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(h)
	f.Add("")
	f.Add("$argon2id$v=19$m=65536,t=3,p=4$" + rawB64(16) + "$" + rawB64(32))
	f.Add("$argon2id$v=19$m=0,t=0,p=0$$")

	f.Fuzz(func(t *testing.T, s string) {
		r, err := parsePHC(s)
		if err != nil {
			if r != nil {
				t.Fatalf("result returned alongside error: %v", err)
			}
			return
		}
		if r.time == 0 || r.memory == 0 || r.threads == 0 {
			t.Fatalf("zero parameter accepted: m=%d t=%d p=%d", r.memory, r.time, r.threads)
		}
		if r.memory > 4*1024*1024 || r.time > 1000 {
			t.Fatalf("cost bound exceeded: m=%d t=%d", r.memory, r.time)
		}
		if len(r.salt) < 8 || len(r.salt) > MaxArgonSaltLen {
			t.Fatalf("salt length %d accepted", len(r.salt))
		}
		if len(r.expectedHash) < 16 || len(r.expectedHash) > MaxArgonKeyLen {
			t.Fatalf("digest length %d accepted", len(r.expectedHash))
		}
	})
}

func FuzzVerifyPassword(f *testing.F) {
	h, err := HashPassword("testPassword123", cheapArgon...)
	if err != nil {
		f.Fatal(err)
	}
	f.Add("testPassword123", h)
	f.Add("", "")
	f.Add("x", "$argon2id$v=19$m=8192,t=1,p=1$"+rawB64(16)+"$"+rawB64(32))

	f.Fuzz(func(t *testing.T, password, hash string) {
		// parsePHC admits m up to 4 GiB from untrusted input; clamp before
		// letting the fuzzer choose the KDF cost.
		if r, err := parsePHC(hash); err == nil &&
			(r.memory > testArgonMemory || r.time > testArgonTime || r.threads > testArgonThreads) {
			return
		}
		_ = VerifyPassword(password, hash)
	})
}

func BenchmarkHashPasswordDefault(b *testing.B) {
	for b.Loop() {
		if _, err := HashPassword("testPassword123"); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkVerifyPasswordDefault(b *testing.B) {
	hash, err := HashPassword("testPassword123")
	if err != nil {
		b.Fatal(err)
	}
	for b.Loop() {
		if err := VerifyPassword("testPassword123", hash); err != nil {
			b.Fatal(err)
		}
	}
}

// A record's cost is read without running it, so a loader tells one this
// package will not run, or one under its floor, before a password arrives
func TestPHCCostReadsARecordWithoutRunningIt(t *testing.T) {
	steep, err := PHCCost("$argon2id$v=19$m=4194304,t=1000,p=255$" + rawB64(16) + "$" + rawB64(32))
	noErr(t, err, "the steepest record the parser takes")
	eq(t, steep, Cost{Time: 1000, Memory: 4194304, Threads: 255}, "its cost")
	errIs(t, steep.Validate(), ErrPHCCostTooHigh, "a cost VerifyPassword refuses")

	cheap, err := PHCCost(phcFor("testPassword123", make([]byte, 16), DefaultArgonKeyLen))
	noErr(t, err, "a cheap record")
	eq(t, cheap, Cost{Time: testArgonTime, Memory: testArgonMemory, Threads: testArgonThreads}, "its cost")
	noErr(t, cheap.Validate(), "a cost that runs here")
	isTrue(t, !cheap.AtLeast(DefaultCost()), "a record under the default wants a rehash")
}

// A record of another algorithm is refused without the field repeated: a
// loader prints the error, and the field is whatever was put where a hash goes
func TestAPHCErrorDoesNotRepeatTheAlgorithmField(t *testing.T) {
	_, err := PHCCost("$hunter2hunter2$v=19$m=8,t=1,p=1$" + rawB64(16) + "$" + rawB64(32))
	errIs(t, err, ErrPHCInvalidFormat, "another algorithm")
	isTrue(t, !strings.Contains(err.Error(), "hunter2"), "the error repeats the record: "+err.Error())
}

func TestVerifyPasswordCostCeiling(t *testing.T) {
	const pw = "testPassword123"
	// well-formed per PHC, refused before the KDF runs
	over := fmt.Sprintf("$argon2id$v=%d$m=%d,t=1,p=1$%s$%s",
		argon2.Version, MaxVerifyArgonMemory+1, rawB64(16), rawB64(32))
	noErr(t, ValidatePHCHashFormat(over), "format validation is unaffected")
	errIs(t, VerifyPassword(pw, over), ErrPHCCostTooHigh, "memory over ceiling")

	overTime := fmt.Sprintf("$argon2id$v=%d$m=8192,t=%d,p=1$%s$%s",
		argon2.Version, MaxVerifyArgonTime+1, rawB64(16), rawB64(32))
	errIs(t, VerifyPassword(pw, overTime), ErrPHCCostTooHigh, "time over ceiling")
	_, err := MigrateFromPHC("u", pw, over)
	errIs(t, err, ErrPHCCostTooHigh, "migration honors the ceiling")
}
