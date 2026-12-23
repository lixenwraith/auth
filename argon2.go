package auth

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"weak"

	"github.com/lixenwraith/auth/internal/argon2"
)

// Default Argon2id parameters
const (
	DefaultArgonTime    = 3         // iterations
	DefaultArgonMemory  = 64 * 1024 // KiB
	DefaultArgonThreads = 4
	DefaultArgonSaltLen = 16
	DefaultArgonKeyLen  = 32
	// a new password's length in bytes; verification takes shorter ones
	MinPasswordLen = 8
	MaxPasswordLen = 1024
	// upper bounds for untrusted PHC input
	MaxArgonSaltLen = 64
	MaxArgonKeyLen  = 64
	MaxPHCHashLen   = 256
)

// Execution budget for every Argon2 entry point.
// parsePHC accepts the full PHC range (m <= 4 GiB, t <= 1000, p <= 255) because
// those values are well-formed; running them is a different decision. One
// crafted record would otherwise allocate 4 GiB. Generation uses the same
// limits so this package cannot create records its verifier refuses to execute.
const (
	MaxVerifyArgonMemory  = 256 * 1024 // KiB
	MaxVerifyArgonTime    = 16
	MaxVerifyArgonThreads = 16
	// KiB-passes: prevent simultaneously maximizing memory and iterations.
	MaxVerifyArgonWork = 4 * DefaultArgonMemory * DefaultArgonTime
)

// Cost is an Argon2id cost as a settings file carries it: passes, memory in
// KiB and lanes
type Cost struct {
	Time    uint32 `toml:"time" json:"time"`
	Memory  uint32 `toml:"memory" json:"memory"`
	Threads uint8  `toml:"threads" json:"threads"`
}

// DefaultCost is what HashPassword and NewCredential spend without options
func DefaultCost() Cost {
	return Cost{Time: DefaultArgonTime, Memory: DefaultArgonMemory, Threads: DefaultArgonThreads}
}

// Validate reports a cost no entry point runs, naming the field and its limit:
// a malformed one under ErrArgonInvalidParams, one past the execution budget
// under ErrPHCCostTooHigh. It holds a cost to no floor: AtLeast does.
func (c Cost) Validate() error {
	return c.check(ErrArgonInvalidParams, ErrPHCCostTooHigh)
}

// check is the one judge of a cost, so the PHC and the SCRAM entries refuse
// the same ones in the same words, each under its own two sentinels
func (c Cost) check(malformed, over error) error {
	switch {
	case c.Time == 0:
		return fmt.Errorf("%w: time must be at least 1", malformed)
	case c.Threads == 0:
		return fmt.Errorf("%w: threads must be at least 1", malformed)
	case c.Memory < 8*uint32(c.Threads):
		return fmt.Errorf("%w: memory must be at least 8 KiB a thread, %d KiB", malformed, 8*uint32(c.Threads))
	case c.Memory > MaxVerifyArgonMemory:
		return fmt.Errorf("%w: memory %d KiB exceeds %d", over, c.Memory, MaxVerifyArgonMemory)
	case c.Time > MaxVerifyArgonTime:
		return fmt.Errorf("%w: time %d exceeds %d", over, c.Time, MaxVerifyArgonTime)
	case c.Threads > MaxVerifyArgonThreads:
		return fmt.Errorf("%w: threads %d exceeds %d", over, c.Threads, MaxVerifyArgonThreads)
	case uint64(c.Memory)*uint64(c.Time) > MaxVerifyArgonWork:
		return fmt.Errorf("%w: memory*time exceeds %d KiB-passes", over, MaxVerifyArgonWork)
	}
	return nil
}

// AtLeast reports a cost no cheaper than floor in time and memory, what a
// loader holds a stored cost to. Lanes change no work and are not compared.
func (c Cost) AtLeast(floor Cost) bool {
	return c.Time >= floor.Time && c.Memory >= floor.Memory
}

// argonParams is what the options set
type argonParams struct {
	Cost
	keyLen  uint32
	saltLen uint32
}

// Option sets the cost HashPassword or NewCredential spends
type Option func(*argonParams)

// WithTime sets the passes; zero keeps the default, as for WithMemory and WithThreads
func WithTime(t uint32) Option {
	return func(p *argonParams) {
		if t > 0 {
			p.Time = t
		}
	}
}

// WithMemory sets the memory, in KiB
func WithMemory(m uint32) Option {
	return func(p *argonParams) {
		if m > 0 {
			p.Memory = m
		}
	}
}

func WithThreads(t uint8) Option {
	return func(p *argonParams) {
		if t > 0 {
			p.Threads = t
		}
	}
}

// WithCost sets all three as a settings file gave them: a zero field is
// refused, where a key the file lost would otherwise pass for the default
func WithCost(c Cost) Option {
	return func(p *argonParams) {
		p.Cost = c
	}
}

// KDF runs Argon2id, no more derivations at once than its bound and the next
// caller waiting, in memory it uses again from one to the next: 64 MiB for each
// at once at the default cost. The package's functions run on one without a
// bound, as the zero value is. It is safe for concurrent use and is not copied.
type KDF struct {
	slots chan struct{} // one a derivation; nil for no bound
	mu    sync.Mutex
	idle  []weak.Pointer[[]argon2.Block] // all zero, and a collection's to take
}

// NewKDF runs at most n derivations at once; it panics without a bound
func NewKDF(n int) *KDF {
	if n < 1 {
		panic("auth: a KDF needs a bound")
	}
	return &KDF{slots: make(chan struct{}, n)}
}

// shared is what the package's functions run on
var shared KDF

// derive runs a cost its caller has checked
func (k *KDF) derive(password string, salt []byte, c Cost, keyLen uint32) []byte {
	if k.slots != nil {
		k.slots <- struct{}{}
		defer func() { <-k.slots }()
	}
	var blocks *[]argon2.Block
	key := argon2.IDKey(password, salt, c.Time, c.Memory, c.Threads, keyLen, func(n int) []argon2.Block {
		if blocks = k.take(n); blocks == nil {
			blocks = new(make([]argon2.Block, n))
		}
		return *blocks
	})
	k.mu.Lock()
	defer k.mu.Unlock()
	k.idle = append(k.idle, weak.Make(blocks))
	return key
}

// take is idle memory of n blocks, nil for none. Memory of another size is left
// to its own cost: a cheap derivation would hold what a costly one had.
func (k *KDF) take(n int) *[]argon2.Block {
	k.mu.Lock()
	defer k.mu.Unlock()
	for i, kept := range slices.Backward(k.idle) {
		blocks := kept.Value()
		if blocks != nil && len(*blocks) != n {
			continue
		}
		k.idle = slices.Delete(k.idle, i, i+1)
		if blocks != nil {
			return blocks
		}
	}
	return nil
}

// HashPassword is the Argon2id PHC record of a new password
func HashPassword(password string, opts ...Option) (string, error) {
	return shared.HashPassword(password, opts...)
}

// HashPassword is the function of its name run by k, as are k's other methods
func (k *KDF) HashPassword(password string, opts ...Option) (string, error) {
	if len(password) < MinPasswordLen {
		return "", ErrWeakPassword
	}
	if len(password) > MaxPasswordLen {
		return "", ErrPasswordTooLong
	}

	params := &argonParams{Cost: DefaultCost(), keyLen: DefaultArgonKeyLen, saltLen: DefaultArgonSaltLen}
	for _, opt := range opts {
		if opt != nil {
			opt(params)
		}
	}
	if err := params.Cost.Validate(); err != nil {
		return "", err
	}

	salt := make([]byte, params.saltLen)
	rand.Read(salt)

	hash := k.derive(password, salt, params.Cost, params.keyLen)
	defer clear(hash)

	saltB64 := base64.RawStdEncoding.EncodeToString(salt)
	hashB64 := base64.RawStdEncoding.EncodeToString(hash)
	return fmt.Sprintf("$argon2id$v=%d$m=%d,t=%d,p=%d$%s$%s",
		argon2.Version, params.Memory, params.Time, params.Threads, saltB64, hashB64), nil
}

// VerifyPassword checks a password against a PHC record. It sets no minimum
// length, so a record made before MinPasswordLen still verifies.
func VerifyPassword(password, phcHash string) error {
	return shared.VerifyPassword(password, phcHash)
}

func (k *KDF) VerifyPassword(password, phcHash string) error {
	r, err := k.verifyPHC(password, phcHash)
	if r != nil {
		clear(r.derived)
	}
	return err
}

// MigrateFromPHC verifies the password and makes the SCRAM credential of the
// record's own salt and cost, reusing its digest where that is 32 bytes
func MigrateFromPHC(username, password, phcHash string) (*Credential, error) {
	return shared.MigrateFromPHC(username, password, phcHash)
}

func (k *KDF) MigrateFromPHC(username, password, phcHash string) (*Credential, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	r, err := k.verifyPHC(password, phcHash)
	if err != nil {
		return nil, err
	}
	defer clear(r.derived)
	if err := validateSalt(r.salt); err != nil {
		return nil, err
	}
	if len(r.derived) == DefaultArgonKeyLen {
		return credentialFromSaltedPassword(username, r.derived, r.salt, r.time, r.memory, r.threads), nil
	}
	// Non-standard digest length: derive at the required key length.
	return k.DeriveCredential(username, password, r.salt, r.time, r.memory, r.threads)
}

// key derivation split from the KDF so callers holding a salted
// password can build a credential without re-running Argon2.
func credentialFromSaltedPassword(username string, saltedPassword, salt []byte, time, memory uint32, threads uint8) *Credential {
	clientKey := computeHMAC(saltedPassword, []byte("Client Key"))
	defer clear(clientKey)
	serverKey := computeHMAC(saltedPassword, []byte("Server Key"))
	storedKey := sha256.Sum256(clientKey)

	return &Credential{
		Username:     username,
		Salt:         append([]byte(nil), salt...),
		ArgonTime:    time,
		ArgonMemory:  memory,
		ArgonThreads: threads,
		StoredKey:    storedKey[:],
		ServerKey:    serverKey,
	}
}

// ValidatePHCHashFormat checks if a hash string has a valid and complete
// PHC format for Argon2id. It validates structure, parameters, and encoding,
// but does not verify a password against the hash.
func ValidatePHCHashFormat(phcHash string) error {
	_, err := parsePHC(phcHash)
	return err
}

// PHCCost reads a record's cost without running it: Validate then says
// whether VerifyPassword would run it here, AtLeast whether it wants a rehash
func PHCCost(phcHash string) (Cost, error) {
	r, err := parsePHC(phcHash)
	if err != nil {
		return Cost{}, err
	}
	return r.cost(), nil
}

// parsed + verified PHC material, reused to avoid a second KDF pass
type phcResult struct {
	derived      []byte
	expectedHash []byte
	salt         []byte
	time         uint32
	memory       uint32
	threads      uint8
}

func (r *phcResult) cost() Cost {
	return Cost{Time: r.time, Memory: r.memory, Threads: r.threads}
}

// parsePHC validates the record without executing the KDF.
func parsePHC(phcHash string) (*phcResult, error) {
	if len(phcHash) > MaxPHCHashLen {
		return nil, fmt.Errorf("%w: encoded hash exceeds %d bytes", ErrPHCInvalidFormat, MaxPHCHashLen)
	}

	parts := strings.Split(phcHash, "$")
	if len(parts) != 6 {
		return nil, fmt.Errorf("%w: expected 6 parts, got %d", ErrPHCInvalidFormat, len(parts))
	}
	if parts[0] != "" {
		return nil, fmt.Errorf("%w: hash must start with $", ErrPHCInvalidFormat)
	}
	if parts[1] != "argon2id" {
		// the field is not repeated: it is whatever was put where a hash belongs
		return nil, fmt.Errorf("%w: unsupported algorithm, expected argon2id", ErrPHCInvalidFormat)
	}

	version, ok := phcNumber(parts[2], "v=", 32)
	if !ok {
		return nil, fmt.Errorf("%w: invalid version format", ErrPHCInvalidFormat)
	}
	if version != argon2.Version {
		return nil, fmt.Errorf("%w: unsupported version %d, expected %d", ErrPHCInvalidFormat, version, argon2.Version)
	}

	m, rest, _ := strings.Cut(parts[3], ",")
	t, p, _ := strings.Cut(rest, ",")
	memory, mOK := phcNumber(m, "m=", 32)
	time, tOK := phcNumber(t, "t=", 32)
	threads, pOK := phcNumber(p, "p=", 8)
	if !mOK || !tOK || !pOK {
		return nil, fmt.Errorf("%w: failed to parse parameters", ErrPHCInvalidFormat)
	}

	if time == 0 || threads == 0 || memory < 8*threads {
		return nil, fmt.Errorf("%w: invalid Argon2 parameters", ErrPHCInvalidFormat)
	}
	if memory > 4*1024*1024 {
		return nil, fmt.Errorf("%w: memory parameter exceeds maximum (4GB)", ErrPHCInvalidFormat)
	}
	if time > 1000 {
		return nil, fmt.Errorf("%w: time parameter exceeds maximum (1000)", ErrPHCInvalidFormat)
	}
	salt, err := decodeBase64(parts[4], phcBase64, MaxArgonSaltLen)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPHCInvalidSalt, err)
	}
	if len(salt) < 8 {
		return nil, fmt.Errorf("%w: salt too short (%d bytes)", ErrPHCInvalidSalt, len(salt))
	}

	hash, err := decodeBase64(parts[5], phcBase64, MaxArgonKeyLen)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrPHCInvalidHash, err)
	}
	if len(hash) < 16 {
		return nil, fmt.Errorf("%w: hash too short (%d bytes)", ErrPHCInvalidHash, len(hash))
	}

	return &phcResult{
		expectedHash: hash,
		salt:         salt,
		time:         uint32(time),
		memory:       uint32(memory),
		threads:      uint8(threads),
	}, nil
}

// phcNumber reads the number behind name in the one spelling a record has for
// it, without a sign or a leading zero
func phcNumber(field, name string, bits int) (uint64, bool) {
	digits, named := strings.CutPrefix(field, name)
	n, err := strconv.ParseUint(digits, 10, bits)
	return n, named && err == nil && (digits[0] != '0' || digits == "0")
}

// verifyPHC validates format, bounds the password, runs the KDF once, and
// constant-time compares against the encoded digest.
func (k *KDF) verifyPHC(password, phcHash string) (*phcResult, error) {
	if len(password) > MaxPasswordLen {
		return nil, ErrPasswordTooLong
	}

	r, err := parsePHC(phcHash)
	if err != nil {
		return nil, err
	}

	// Bound the KDF before it runs; the record is untrusted input
	if err := r.cost().Validate(); err != nil {
		return nil, err
	}

	r.derived = k.derive(password, r.salt, r.cost(), uint32(len(r.expectedHash)))
	if subtle.ConstantTimeCompare(r.derived, r.expectedHash) != 1 {
		clear(r.derived)
		return nil, ErrInvalidCredentials
	}
	return r, nil
}
