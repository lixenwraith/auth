package auth

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"
)

const (
	// ScramHandshakeTimeout is how long a handshake has to finish: a client's,
	// and a server's unless WithHandshakeTimeout gives it another
	ScramHandshakeTimeout = 30 * time.Second
	// ScramCleanupInterval defines how often expired handshakes are cleaned
	ScramCleanupInterval = 15 * time.Second
	// ScramMaxHandshakes bounds a server's handshakes in flight unless
	// WithHandshakeLimit gives it another. Caps memory, not compute: a hello
	// costs one HMAC. Rate limiting upstream remains the control for floods.
	ScramMaxHandshakes = 4096
	MaxUsernameLen     = 256
	MaxClientNonceLen  = 256
	MaxFullNonceLen    = 512
	// MaxChannelBindingLen fits a SHA-512 certificate hash or an RFC 9266 exporter
	MaxChannelBindingLen = 64
	// MinDecoyKeyLen is the least key NewScramServerWithDecoyKey takes
	MinDecoyKeyLen = 32
)

// Credential is one user's verifier: what a server checks a proof against,
// never the password. encoding/json writes Export's form and reads it by its
// own rules (a key in any case, a stray one passed over): ImportCredential is
// the strict reader, and a decoded struct is not yet a validated one. Of TOML
// the tags name the scalars alone: the bytes are base64 text through Export.
type Credential struct {
	Username     string `toml:"username" json:"username"`
	Salt         []byte `toml:"-" json:"salt"`
	ArgonTime    uint32 `toml:"argon_time" json:"argon_time"`
	ArgonMemory  uint32 `toml:"argon_memory" json:"argon_memory"`
	ArgonThreads uint8  `toml:"argon_threads" json:"argon_threads"`
	StoredKey    []byte `toml:"-" json:"stored_key"` // SHA256(ClientKey)
	ServerKey    []byte `toml:"-" json:"server_key"`
}

// CredentialText is Export's form as a struct, the bytes as base64 text: what a
// TOML or a JSON decoder fills from a file's table or a body. Credential checks
// it; a stray key, or a field left out, is the decoder's to refuse by name.
type CredentialText struct {
	Username     string `toml:"username" json:"username"`
	Salt         string `toml:"salt" json:"salt"`
	ArgonTime    uint32 `toml:"argon_time" json:"argon_time"`
	ArgonMemory  uint32 `toml:"argon_memory" json:"argon_memory"`
	ArgonThreads uint8  `toml:"argon_threads" json:"argon_threads"`
	StoredKey    string `toml:"stored_key" json:"stored_key"`
	ServerKey    string `toml:"server_key" json:"server_key"`
}

// Credential reads the text and validates what it holds, by ImportCredential's
// rules: its base64 is canonical, with no line break
func (t CredentialText) Credential() (*Credential, error) {
	salt, err := decodeBase64(t.Salt, paddedBase64, MaxArgonSaltLen)
	if err != nil {
		return nil, ErrCredInvalidSalt
	}
	storedKey, err := decodeBase64(t.StoredKey, paddedBase64, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCredInvalidStoredKey, err)
	}
	serverKey, err := decodeBase64(t.ServerKey, paddedBase64, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCredInvalidServerKey, err)
	}
	c := &Credential{
		Username: t.Username, Salt: salt,
		ArgonTime: t.ArgonTime, ArgonMemory: t.ArgonMemory, ArgonThreads: t.ArgonThreads,
		StoredKey: storedKey, ServerKey: serverKey,
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
}

// Cost is the Argon2id cost the credential was derived at
func (c *Credential) Cost() Cost {
	return Cost{Time: c.ArgonTime, Memory: c.ArgonMemory, Threads: c.ArgonThreads}
}

// SameProfile reports two credentials of one cost and salt length: what a
// server's credentials share, so a challenge tells no account from another
func (c *Credential) SameProfile(other *Credential) bool {
	return c != nil && other != nil && c.Cost() == other.Cost() && len(c.Salt) == len(other.Salt)
}

// Export is the credential as a configuration file or a JSON body carries it
func (c *Credential) Export() map[string]any {
	return map[string]any{
		"username":      c.Username,
		"salt":          base64.StdEncoding.EncodeToString(c.Salt),
		"argon_time":    c.ArgonTime,
		"argon_memory":  c.ArgonMemory,
		"argon_threads": c.ArgonThreads,
		"stored_key":    base64.StdEncoding.EncodeToString(c.StoredKey),
		"server_key":    base64.StdEncoding.EncodeToString(c.ServerKey),
	}
}

// ImportCredential reads what Export wrote, as a TOML or a JSON decoder hands
// it over, and validates it. A key Export does not write is refused by name:
// a misspelled one would otherwise read as a missing one, or pass unseen.
func ImportCredential(data map[string]any) (*Credential, error) {
	var unknown []string
	for key := range data {
		switch key {
		case "username", "salt", "argon_time", "argon_memory", "argon_threads", "stored_key", "server_key":
		default:
			unknown = append(unknown, key)
		}
	}
	if len(unknown) > 0 {
		// cut at 64 runes: where the map was a peer's JSON, the name's length is its choice
		return nil, fmt.Errorf("%w %.64q", ErrCredUnknownKey, slices.Min(unknown))
	}

	username, ok := data["username"].(string)
	if !ok {
		return nil, ErrCredMissingUsername
	}

	salt, ok := data["salt"].(string)
	if !ok {
		return nil, ErrCredMissingSalt
	}

	getNumber := func(key string, bits int, missing error) (uint64, error) {
		v, ok := data[key]
		if !ok {
			return 0, missing
		}
		n, err := credentialNumber(v, bits)
		if err != nil {
			return 0, fmt.Errorf("%w: %s", err, key)
		}
		return n, nil
	}
	t, err := getNumber("argon_time", 32, ErrCredMissingTime)
	if err != nil {
		return nil, err
	}
	m, err := getNumber("argon_memory", 32, ErrCredMissingMemory)
	if err != nil {
		return nil, err
	}
	p, err := getNumber("argon_threads", 8, ErrCredMissingThreads)
	if err != nil {
		return nil, err
	}

	storedKey, ok := data["stored_key"].(string)
	if !ok {
		return nil, ErrCredMissingStoredKey
	}
	serverKey, ok := data["server_key"].(string)
	if !ok {
		return nil, ErrCredMissingServerKey
	}
	return CredentialText{
		Username: username, Salt: salt,
		ArgonTime: uint32(t), ArgonMemory: uint32(m), ArgonThreads: uint8(p),
		StoredKey: storedKey, ServerKey: serverKey,
	}.Credential()
}

// credentialNumber reads a field of bits bits from a number of any integer
// kind, an integral float or a json.Number, whichever a decoder made of it,
// all by their decimal text so one rule judges them. A whole number with a
// minus sign or past the field is out of range; anything else is no number.
func credentialNumber(value any, bits int) (uint64, error) {
	text, _ := value.(json.Number) // what is no number leaves no text, which parses as none
	switch v := reflect.ValueOf(value); {
	case v.CanInt():
		text = json.Number(strconv.FormatInt(v.Int(), 10))
	case v.CanUint():
		text = json.Number(strconv.FormatUint(v.Uint(), 10))
	case v.CanFloat():
		text = json.Number(strconv.FormatFloat(v.Float(), 'f', -1, 64))
	}
	digits, negative := strings.CutPrefix(string(text), "-")
	n, err := strconv.ParseUint(digits, 10, bits)
	switch {
	case errors.Is(err, strconv.ErrRange), err == nil && negative:
		return 0, ErrCredOutOfRange
	case err != nil:
		return 0, ErrCredInvalidType
	}
	return n, nil
}

// Validate checks a credential before persistence or registration. Credentials
// use one deployment-wide KDF profile to avoid revealing account existence.
func (c *Credential) Validate() error {
	if c == nil {
		return ErrInvalidCredentials
	}
	if err := ValidateUsername(c.Username); err != nil {
		return err
	}
	if err := validateSalt(c.Salt); err != nil {
		return err
	}
	if err := checkScramCost(c.Cost()); err != nil {
		return err
	}
	if len(c.StoredKey) != sha256.Size {
		return ErrCredInvalidStoredKey
	}
	if len(c.ServerKey) != sha256.Size {
		return ErrCredInvalidServerKey
	}
	return nil
}

// ValidateUsername is the rule both sides hold a name to: 1 to MaxUsernameLen
// bytes of UTF-8 without a comma, an equals sign or a control character
func ValidateUsername(username string) error {
	if username == "" || len(username) > MaxUsernameLen || !utf8.ValidString(username) {
		return ErrSCRAMInvalidUsername
	}
	for _, r := range username {
		if r == ',' || r == '=' || unicode.IsControl(r) {
			return ErrSCRAMInvalidUsername
		}
	}
	return nil
}

func validNonce(nonce string, maxLen int) bool {
	if len(nonce) == 0 || len(nonce) > maxLen {
		return false
	}
	for i := range nonce {
		if nonce[i] < 0x21 || nonce[i] > 0x7e || nonce[i] == ',' {
			return false
		}
	}
	return true
}

func validateSalt(salt []byte) error {
	if len(salt) < DefaultArgonSaltLen {
		return ErrSCRAMSaltTooShort
	}
	if len(salt) > MaxArgonSaltLen {
		return ErrSCRAMSaltTooLong
	}
	return nil
}

// checkScramCost is Cost.Validate under the SCRAM sentinels
func checkScramCost(c Cost) error {
	return c.check(ErrSCRAMZeroParams, ErrSCRAMParamsTooLarge)
}

// NewCredential provisions a credential with a fresh random salt and one KDF
// pass. The same options and password policy as HashPassword apply.
func NewCredential(username, password string, opts ...Option) (*Credential, error) {
	return shared.NewCredential(username, password, opts...)
}

func (k *KDF) NewCredential(username, password string, opts ...Option) (*Credential, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if len(password) < MinPasswordLen {
		return nil, ErrWeakPassword
	}
	params := &argonParams{Cost: DefaultCost()}
	for _, opt := range opts {
		if opt != nil {
			opt(params)
		}
	}
	salt := make([]byte, DefaultArgonSaltLen)
	rand.Read(salt)
	return k.DeriveCredential(username, password, salt, params.Time, params.Memory, params.Threads)
}

// DeriveCredential runs the KDF over password under the salt and cost given.
// It sets no minimum length, so a password older than MinPasswordLen derives.
func DeriveCredential(username, password string, salt []byte, time, memory uint32, threads uint8) (*Credential, error) {
	return shared.DeriveCredential(username, password, salt, time, memory, threads)
}

func (k *KDF) DeriveCredential(username, password string, salt []byte, time, memory uint32, threads uint8) (*Credential, error) {
	if err := ValidateUsername(username); err != nil {
		return nil, err
	}
	if err := validateSalt(salt); err != nil {
		return nil, err
	}
	cost := Cost{Time: time, Memory: memory, Threads: threads}
	if err := checkScramCost(cost); err != nil {
		return nil, err
	}
	if len(password) > MaxPasswordLen {
		return nil, ErrPasswordTooLong
	}

	saltedPassword := k.derive(password, salt, cost, DefaultArgonKeyLen)
	defer clear(saltedPassword)
	return credentialFromSaltedPassword(username, saltedPassword, salt, time, memory, threads), nil
}

// handshake is one exchange between its challenge and its proof
type handshake struct {
	username    string
	clientNonce string
	challenge   ServerFirstMessage // as sent: the proof signs it
	credential  *Credential        // the username's, or nobody
	createdAt   time.Time
	verifying   atomic.Int32 // set while a proof is checked, so no second one is
	prev, next  *handshake   // in ScramServer.order
}

// nobody is the credential of every unknown username: no proof yields a key that
// hashes to zeros, and no server lists it
var nobody = &Credential{StoredKey: make([]byte, sha256.Size)}

// ScramServer holds the credentials and the handshakes in flight. It is safe
// for concurrent use and is not copied; Stop ends it.
type ScramServer struct {
	credentials   map[string]*Credential
	handshakes    map[string]*handshake
	order         *handshake // the ring's head, oldest next: one timeout makes creation order expiry order
	decoy         hash.Hash  // HMAC under the decoy key, for stable decoy salts
	decoyIn       []byte     // what it last read
	decoyOut      []byte     // and what it made of it
	decoyTemplate Credential // param/salt-length shape mirrored to unknown users
	serverLimits
	mu            sync.RWMutex
	cleanupTicker *time.Ticker
	cleanupStop   chan struct{}
	stopOnce      sync.Once
	refused       error // why no step runs: ErrSCRAMStopped, or the option it was made with
}

// serverLimits is what the server options set, before a server exists
type serverLimits struct {
	limit   int           // handshakes in flight
	timeout time.Duration // of one handshake
	profile Credential    // the credentials', where one is given
}

// ScramServerOption sets one server's limit in place of the package's. A
// value outside its range is refused: by NewScramServerWithDecoyKey's error,
// or by every step of the server NewScramServer returns. Nil ones are ignored.
type ScramServerOption func(*serverLimits) error

// the most WithHandshakeLimit and WithHandshakeTimeout take
const (
	maxHandshakeLimit   = 1 << 20
	maxHandshakeTimeout = time.Hour
)

// WithHandshakeLimit sets how many handshakes the server holds in flight, from
// 1 to 1<<20, in place of ScramMaxHandshakes
func WithHandshakeLimit(n int) ScramServerOption {
	return func(l *serverLimits) error {
		if n < 1 || n > maxHandshakeLimit {
			return fmt.Errorf("%w: a handshake limit is 1 to %d", ErrSCRAMServerOption, maxHandshakeLimit)
		}
		l.limit = n
		return nil
	}
}

// WithHandshakeTimeout sets how long a client has from the challenge to its
// proof, over zero and an hour at most, in place of ScramHandshakeTimeout. A
// client still gives its own exchange ScramHandshakeTimeout.
func WithHandshakeTimeout(d time.Duration) ScramServerOption {
	return func(l *serverLimits) error {
		if d <= 0 || d > maxHandshakeTimeout {
			return fmt.Errorf("%w: a handshake timeout is over 0 and at most %v", ErrSCRAMServerOption, maxHandshakeTimeout)
		}
		l.timeout = d
		return nil
	}
}

// WithProfile holds every credential to a cost and a salt of DefaultArgonSaltLen,
// and shows an unknown name that cost from the first hello on. Without it the
// first credential added sets both: until then an unknown name is shown
// DefaultCost, which tells it from the first user where that is another cost.
func WithProfile(c Cost) ScramServerOption {
	return func(l *serverLimits) error {
		if err := checkScramCost(c); err != nil {
			return fmt.Errorf("%w: %w", ErrSCRAMServerOption, err)
		}
		l.profile = profileOf(c, DefaultArgonSaltLen)
		return nil
	}
}

// NewScramServer uses a random per-instance decoy key. For restarts or replicas,
// use NewScramServerWithDecoyKey with a stable, shared, secret key.
func NewScramServer(opts ...ScramServerOption) *ScramServer {
	key := make([]byte, MinDecoyKeyLen)
	rand.Read(key)
	s, err := NewScramServerWithDecoyKey(key, opts...)
	clear(key)
	if err != nil {
		s = &ScramServer{refused: err}
		s.stopOnce.Do(func() {}) // nothing was started for Stop to end
	}
	return s
}

// NewScramServerWithDecoyKey keeps unknown-user salts stable across restarts and
// replicas. Persist a cryptographically random key separately from credentials.
func NewScramServerWithDecoyKey(key []byte, opts ...ScramServerOption) (*ScramServer, error) {
	if len(key) < MinDecoyKeyLen {
		return nil, ErrSCRAMDecoyKey
	}
	limits := serverLimits{limit: ScramMaxHandshakes, timeout: ScramHandshakeTimeout}
	for _, opt := range opts {
		if opt == nil {
			continue
		}
		if err := opt(&limits); err != nil {
			return nil, err
		}
	}
	s := &ScramServer{
		credentials: make(map[string]*Credential), handshakes: make(map[string]*handshake), order: new(handshake),
		decoy: hmac.New(sha256.New, key), decoyTemplate: limits.profile, serverLimits: limits,
		cleanupTicker: time.NewTicker(ScramCleanupInterval), cleanupStop: make(chan struct{}),
	}
	s.order.prev, s.order.next = s.order, s.order
	go s.cleanupLoop()
	return s, nil
}

// decoySaltLocked is the salt an unknown username is shown, the same each time
// and on every server and version under one key: a salt that changed would tell
// a decoy. Caller holds s.mu for as long as it reads the salt.
func (s *ScramServer) decoySaltLocked(username string) []byte {
	n := max(len(s.decoyTemplate.Salt), DefaultArgonSaltLen)
	s.decoyOut = s.decoyOut[:0]
	for i := int64(0); len(s.decoyOut) < n; i++ {
		s.decoyIn = append(append(append(s.decoyIn[:0], "auth/scram/decoy|"...), username...), '|')
		s.decoyIn = strconv.AppendInt(s.decoyIn, i, 10)
		s.decoy.Reset()
		s.decoy.Write(s.decoyIn)
		s.decoyOut = s.decoy.Sum(s.decoyOut)
	}
	return s.decoyOut[:n]
}

// HandshakeTimeout is how long this server gives a client for its proof
func (s *ScramServer) HandshakeTimeout() time.Duration { return s.timeout }

// HandshakeUser is the username a pending handshake was opened for, empty for a
// nonce that names none. It is what a hello claimed, and proves nothing.
func (s *ScramServer) HandshakeUser(fullNonce string) string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if h := s.handshakes[fullNonce]; h != nil {
		return h.username
	}
	return ""
}

// Stop discards credentials and handshakes and refuses further authentication
func (s *ScramServer) Stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.refused = ErrSCRAMStopped
		clear(s.handshakes)
		s.order.prev, s.order.next = s.order, s.order
		clear(s.credentials)
		s.decoy = nil
		s.mu.Unlock()
		close(s.cleanupStop)
		s.cleanupTicker.Stop()
	})
}

func (s *ScramServer) cleanupLoop() {
	for {
		select {
		case <-s.cleanupTicker.C:
			s.cleanupExpiredHandshakes()
		case <-s.cleanupStop:
			return
		}
	}
}

func (s *ScramServer) cleanupExpiredHandshakes() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.evictExpiredLocked(time.Now())
}

// evictExpiredLocked drops timed-out handshakes from the front of the order,
// leaving any whose proof is being checked to its verifier. Caller holds s.mu.
func (s *ScramServer) evictExpiredLocked(now time.Time) {
	cutoff := now.Add(-s.timeout)
	for h := s.order.next; h != s.order && h.createdAt.Before(cutoff); h = h.next {
		if h.verifying.Load() == 0 {
			s.dropLocked(h)
		}
	}
}

// dropOldestLocked makes room in a full table; false when every handshake is
// being verified. Caller holds s.mu.
func (s *ScramServer) dropOldestLocked() bool {
	for h := s.order.next; h != s.order; h = h.next {
		if h.verifying.Load() == 0 {
			s.dropLocked(h)
			return true
		}
	}
	return false
}

// dropLocked forgets h, once: a verifier drops one that a revocation has dropped
// already. It leaves h its own links, so a walk goes on from it.
func (s *ScramServer) dropLocked(h *handshake) {
	if s.handshakes[h.challenge.FullNonce] != h {
		return
	}
	delete(s.handshakes, h.challenge.FullNonce)
	h.prev.next, h.next.prev = h.next, h.prev
}

// ProcessClientFirstMessage opens a handshake and returns its challenge. An
// unknown username gets a stable decoy and fails only at the proof, as a wrong
// password does: a challenge is no evidence that the account exists. A full
// table drops its oldest handshake not being verified, before the lookup, so
// known and unknown fare alike; ErrSCRAMTooManyHandshakes means all are.
func (s *ScramServer) ProcessClientFirstMessage(username, clientNonce string) (ServerFirstMessage, error) {
	if err := ValidateUsername(username); err != nil {
		return ServerFirstMessage{}, err
	}
	if !validNonce(clientNonce, MaxClientNonceLen) {
		return ServerFirstMessage{}, ErrSCRAMInvalidNonce
	}
	fullNonce := clientNonce + rand.Text() // before the lock, which hellos arriving together wait on
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.refused != nil {
		return ServerFirstMessage{}, s.refused
	}

	// the timed-out go first, then the cap: a full table drops its oldest
	now := time.Now()
	s.evictExpiredLocked(now)
	if len(s.handshakes) >= s.limit && !s.dropOldestLocked() {
		return ServerFirstMessage{}, ErrSCRAMTooManyHandshakes
	}

	// Do the decoy work for known users as well, reducing first-message timing
	// differences. Uniform response profiles and application rate limits remain
	// necessary; this is not a constant-time network service.
	cred, salt, cost := nobody, s.decoySaltLocked(username), s.decoyTemplate.Cost()
	if cost.Time == 0 {
		cost = DefaultCost()
	}
	if registered, exists := s.credentials[username]; exists {
		cred, salt, cost = registered, registered.Salt, registered.Cost()
	}
	h := &handshake{
		username: username, clientNonce: fullNonce[:len(clientNonce)], credential: cred, createdAt: now,
		challenge: ServerFirstMessage{
			FullNonce: fullNonce, Salt: base64.StdEncoding.EncodeToString(salt),
			ArgonTime: cost.Time, ArgonMemory: cost.Memory, ArgonThreads: cost.Threads,
		},
		prev: s.order.prev, next: s.order,
	}
	h.prev.next, h.next.prev = h, h
	s.handshakes[fullNonce] = h
	return h.challenge, nil
}

// ProcessClientFinalMessage verifies client proof. A channel binding, when
// given, must equal the client's; an unbound and a bound peer never agree.
func (s *ScramServer) ProcessClientFinalMessage(fullNonce, clientProof string, opts ...ExchangeOption) (ServerFinalMessage, error) {
	binding, err := exchangeBinding(opts)
	if err != nil {
		return ServerFinalMessage{}, err
	}
	if !validNonce(fullNonce, MaxFullNonceLen) {
		return ServerFinalMessage{}, ErrSCRAMInvalidNonce
	}
	// Lookup + CAS under one write lock; closes the sweep race
	s.mu.Lock()
	if s.refused != nil {
		s.mu.Unlock()
		return ServerFinalMessage{}, s.refused
	}
	state, exists := s.handshakes[fullNonce]
	if !exists {
		s.mu.Unlock()
		return ServerFinalMessage{}, ErrSCRAMInvalidNonce
	}
	ok := state.verifying.CompareAndSwap(0, 1)
	s.mu.Unlock()
	if !ok {
		return ServerFinalMessage{}, ErrSCRAMVerifyInProgress
	}

	defer func() {
		// Keep the claim set until deletion: resetting it first permits replay.
		s.mu.Lock()
		s.dropLocked(state)
		s.mu.Unlock()
	}()

	if time.Since(state.createdAt) > s.timeout {
		return ServerFinalMessage{}, ErrSCRAMTimeout
	}

	if len(clientProof) > base64.StdEncoding.EncodedLen(sha256.Size) {
		return ServerFinalMessage{}, ErrSCRAMInvalidProofLen
	}
	clientProofBytes, err := decodeBase64(clientProof, paddedBase64, sha256.Size+1)
	if err != nil {
		return ServerFinalMessage{}, ErrSCRAMInvalidProof
	}

	message := authMessage(state.username, state.clientNonce, state.challenge, binding)
	clientSignature := computeHMAC(state.credential.StoredKey, message)

	// The proof is ClientKey XOR the signature: XOR again recovers ClientKey
	if len(clientProofBytes) != len(clientSignature) {
		return ServerFinalMessage{}, ErrSCRAMInvalidProofLen
	}
	clientKey := make([]byte, len(clientProofBytes))
	defer clear(clientKey)
	subtle.XORBytes(clientKey, clientProofBytes, clientSignature)

	computedStoredKey := sha256.Sum256(clientKey)
	if subtle.ConstantTimeCompare(computedStoredKey[:], state.credential.StoredKey) != 1 {
		return ServerFinalMessage{}, ErrInvalidCredentials
	}

	// Linearize successful authentication against credential replacement/removal.
	s.mu.RLock()
	current := s.credentials[state.username]
	refused := s.refused
	s.mu.RUnlock()
	if refused != nil {
		return ServerFinalMessage{}, refused
	}
	if current != state.credential {
		return ServerFinalMessage{}, ErrInvalidCredentials
	}

	// The server's signature proves to the client that it holds the verifier
	serverSignature := computeHMAC(state.credential.ServerKey, message)

	return ServerFinalMessage{
		ServerSignature: base64.StdEncoding.EncodeToString(serverSignature),
		Username:        state.username,
	}, nil
}

// AddCredential validates and copies a credential. Replacing one invalidates
// that user's pending handshakes, and one the server has already changes nothing.
// The caller may reuse its slices after return. Every one shares the profile
// WithProfile gave, or else the first one's, for the server's life.
func (s *ScramServer) AddCredential(cred *Credential) error {
	if err := cred.Validate(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused != nil {
		return s.refused
	}
	t := &s.decoyTemplate
	if t.ArgonTime != 0 && !t.SameProfile(cred) {
		return ErrSCRAMCredentialProfile
	}
	if held := s.credentials[cred.Username]; held != nil && bytes.Equal(held.Salt, cred.Salt) &&
		hmac.Equal(held.StoredKey, cred.StoredKey) && hmac.Equal(held.ServerKey, cred.ServerKey) {
		return nil
	}
	copy := *cred
	copy.Salt = append([]byte(nil), cred.Salt...)
	copy.StoredKey = append([]byte(nil), cred.StoredKey...)
	copy.ServerKey = append([]byte(nil), cred.ServerKey...)
	s.invalidateHandshakesLocked(copy.Username)
	s.credentials[copy.Username] = &copy
	if t.ArgonTime == 0 {
		s.decoyTemplate = profileOf(copy.Cost(), len(copy.Salt))
	}
	return nil
}

// profileOf is a credential of a cost and a salt length alone
func profileOf(c Cost, saltLen int) Credential {
	return Credential{Salt: make([]byte, saltLen), ArgonTime: c.Time, ArgonMemory: c.Memory, ArgonThreads: c.Threads}
}

// Abandon frees a handshake whose client went away after the challenge, so an
// exchange nobody will finish is not held for the handshake timeout. A handshake
// whose proof is being verified is left to its verifier; an unknown nonce is a no-op.
func (s *ScramServer) Abandon(fullNonce string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if state, ok := s.handshakes[fullNonce]; ok && state.verifying.Load() == 0 {
		s.dropLocked(state)
	}
}

// RemoveCredential revokes future authentication and all pending handshakes.
// Already issued application sessions/tokens must be revoked by the application.
// A username without a credential costs a lookup: its handshakes prove nothing.
func (s *ScramServer) RemoveCredential(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.credentials[username] == nil {
		return
	}
	delete(s.credentials, username)
	s.invalidateHandshakesLocked(username)
}

func (s *ScramServer) invalidateHandshakesLocked(username string) {
	for _, state := range s.handshakes {
		if state.username == username {
			s.dropLocked(state)
		}
	}
}

type scramClientState uint8

const (
	scramClientIdle scramClientState = iota
	scramClientAwaitChallenge
	scramClientAwaitFinal
)

// ScramClient handles one authentication exchange at a time. It is not safe for
// concurrent use; use a separate client per connection.
type ScramClient struct {
	Username          string
	Password          string
	clientNonce       string
	state             scramClientState
	handshakeUsername string
	authMessage       []byte
	serverKey         []byte
	startTime         time.Time
	floor, ceiling    Cost // the band a challenge is held to; the floor's lanes are 1
	ceilingGiven      bool
	kdf               *KDF
	keys              *KeyCache
	held              *derivedKeys // this exchange's, for keys to keep once its server proved
}

// ScramClientOption configures client policy at construction time.
type ScramClientOption func(*ScramClient)

// WithMinArgonCost sets the minimum accepted iterations and memory (KiB).
// Configure from trusted deployment policy, never from a server challenge.
// The default is DefaultArgonTime and DefaultArgonMemory. StartAuthentication
// rejects invalid configuration; reducing these values weakens password safety.
func WithMinArgonCost(time, memory uint32) ScramClientOption {
	return func(c *ScramClient) {
		c.floor.Time, c.floor.Memory = time, memory
	}
}

// WithMaxArgonCost sets the most iterations and memory (KiB) a challenge may
// ask of this client, twice its floor by default: a hostile server otherwise
// spends the package's whole budget on every login it is shown.
func WithMaxArgonCost(time, memory uint32) ScramClientOption {
	return func(c *ScramClient) {
		c.ceiling.Time, c.ceiling.Memory, c.ceilingGiven = time, memory, true
	}
}

// WithMaxArgonThreads sets the most lanes a challenge may ask, the package's
// limit by default. Lanes change no work: this is for a host that runs fewer.
func WithMaxArgonThreads(threads uint8) ScramClientOption {
	return func(c *ScramClient) {
		c.ceiling.Threads = threads
	}
}

// WithKDF has k run the client's derivation: clients that share one derive no
// more at once than its bound, however many log in. The wait for its turn counts
// against ScramHandshakeTimeout.
func WithKDF(k *KDF) ScramClientOption {
	return func(c *ScramClient) {
		if k != nil {
			c.kdf = k
		}
	}
}

// WithKeyCache has the client prove with the keys k keeps for a challenge's
// salt and cost, deriving nothing, and has k keep what an exchange derived once
// its server proved. Kept keys ask no password: k is one password's.
func WithKeyCache(k *KeyCache) ScramClientOption {
	return func(c *ScramClient) { c.keys = k }
}

// NewScramClient creates a client whose floor is the package's production
// defaults and whose ceiling is twice its floor. Override only for a trusted,
// explicitly chosen profile.
func NewScramClient(username, password string, opts ...ScramClientOption) *ScramClient {
	c := &ScramClient{
		Username: username,
		Password: password,
		floor:    Cost{Time: DefaultArgonTime, Memory: DefaultArgonMemory, Threads: 1},
		ceiling:  Cost{Threads: MaxVerifyArgonThreads},
		kdf:      &shared,
	}
	for _, opt := range opts {
		if opt != nil {
			opt(c)
		}
	}
	if !c.ceilingGiven {
		// a floor this would overflow is past the budget, and refused first
		c.ceiling.Time, c.ceiling.Memory = 2*c.floor.Time, 2*c.floor.Memory
	}
	return c
}

// StartAuthentication opens an exchange and returns its first message
func (c *ScramClient) StartAuthentication() (ClientFirstRequest, error) {
	c.Reset()
	if err := checkScramCost(c.floor); err != nil {
		return ClientFirstRequest{}, err
	}
	if !c.ceiling.AtLeast(c.floor) || c.ceiling.Threads < c.floor.Threads {
		return ClientFirstRequest{}, fmt.Errorf("%w: the client's ceiling is under its floor", ErrSCRAMParamsTooLarge)
	}
	if err := ValidateUsername(c.Username); err != nil {
		return ClientFirstRequest{}, err
	}
	// Reject oversized password before the handshake commits to a KDF pass
	if len(c.Password) > MaxPasswordLen {
		return ClientFirstRequest{}, ErrPasswordTooLong
	}

	c.startTime = time.Now()
	c.state = scramClientAwaitChallenge
	c.handshakeUsername = c.Username

	c.clientNonce = rand.Text()

	return ClientFirstRequest{
		Username:    c.Username,
		ClientNonce: c.clientNonce,
	}, nil
}

// ProcessServerFirstMessage handles server challenge. Pass the same channel
// binding the server uses; the binding is learned only after the transport
// connects, which is why it is supplied here rather than at construction.
func (c *ScramClient) ProcessServerFirstMessage(msg ServerFirstMessage, opts ...ExchangeOption) (result ClientFinalRequest, err error) {
	defer func() {
		if err != nil {
			c.Reset()
		}
	}()
	binding, err := exchangeBinding(opts)
	if err != nil {
		return ClientFinalRequest{}, err
	}
	if c.state != scramClientAwaitChallenge {
		return ClientFinalRequest{}, ErrSCRAMInvalidState
	}
	if time.Since(c.startTime) > ScramHandshakeTimeout {
		return ClientFinalRequest{}, ErrSCRAMTimeout
	}
	if !validNonce(msg.FullNonce, MaxFullNonceLen) || !strings.HasPrefix(msg.FullNonce, c.clientNonce) || len(msg.FullNonce) <= len(c.clientNonce) {
		return ClientFinalRequest{}, ErrSCRAMInvalidNonce
	}
	// Password is exported for compatibility; check it again immediately before KDF.
	if len(c.Password) > MaxPasswordLen {
		return ClientFinalRequest{}, ErrPasswordTooLong
	}
	salt, err := decodeBase64(msg.Salt, paddedBase64, MaxArgonSaltLen)
	if err != nil {
		return ClientFinalRequest{}, ErrSCRAMInvalidSalt
	}
	if err := validateSalt(salt); err != nil {
		return ClientFinalRequest{}, err
	}
	cost := Cost{Time: msg.ArgonTime, Memory: msg.ArgonMemory, Threads: msg.ArgonThreads}
	if err := checkScramCost(cost); err != nil {
		return ClientFinalRequest{}, err
	}
	if !cost.AtLeast(c.floor) {
		return ClientFinalRequest{}, fmt.Errorf("%w: a challenge of t=%d, %d KiB under the floor of t=%d, %d KiB",
			ErrSCRAMParamsTooSmall, cost.Time, cost.Memory, c.floor.Time, c.floor.Memory)
	}
	if !c.ceiling.AtLeast(cost) || cost.Threads > c.ceiling.Threads {
		return ClientFinalRequest{}, fmt.Errorf("%w: a challenge of t=%d, %d KiB, p=%d over the ceiling of t=%d, %d KiB, p=%d",
			ErrSCRAMParamsTooLarge, cost.Time, cost.Memory, cost.Threads, c.ceiling.Time, c.ceiling.Memory, c.ceiling.Threads)
	}

	keys := c.keys.take(c.handshakeUsername, salt, cost)
	if keys == nil {
		saltedPassword := c.kdf.derive(c.Password, salt, cost, DefaultArgonKeyLen)
		keys = &derivedKeys{username: c.handshakeUsername, salt: salt, cost: cost,
			clientKey: computeHMAC(saltedPassword, []byte("Client Key")),
			serverKey: computeHMAC(saltedPassword, []byte("Server Key"))}
		clear(saltedPassword)
	}
	storedKey := sha256.Sum256(keys.clientKey)

	c.authMessage = authMessage(c.handshakeUsername, c.clientNonce, msg, binding)
	clientSignature := computeHMAC(storedKey[:], c.authMessage)
	clientProof := make([]byte, len(keys.clientKey))
	subtle.XORBytes(clientProof, keys.clientKey, clientSignature)

	// The client key outlives the proof only for a cache to keep
	if c.serverKey = keys.serverKey; c.keys != nil {
		c.held = keys
	} else {
		clear(keys.clientKey)
	}
	if time.Since(c.startTime) > ScramHandshakeTimeout {
		return ClientFinalRequest{}, ErrSCRAMTimeout
	}
	c.state = scramClientAwaitFinal

	return ClientFinalRequest{
		FullNonce:   msg.FullNonce,
		ClientProof: base64.StdEncoding.EncodeToString(clientProof),
	}, nil
}

// VerifyServerFinalMessage checks the server's signature: only then is the
// login, and anything delivered with it, to be trusted
func (c *ScramClient) VerifyServerFinalMessage(msg ServerFinalMessage) error {
	defer c.Reset() // consume state on success AND failure
	if c.state != scramClientAwaitFinal {
		return ErrSCRAMInvalidState
	}
	if time.Since(c.startTime) > ScramHandshakeTimeout {
		return ErrSCRAMTimeout
	}
	if msg.Username != "" && msg.Username != c.handshakeUsername {
		return ErrSCRAMServerAuthFailed
	}

	expectedSig := computeHMAC(c.serverKey, c.authMessage)

	receivedSig, err := decodeBase64(msg.ServerSignature, paddedBase64, sha256.Size)
	if err != nil {
		return ErrSCRAMServerAuthFailed
	}

	if subtle.ConstantTimeCompare(expectedSig, receivedSig) != 1 {
		return ErrSCRAMServerAuthFailed
	}
	if c.held != nil {
		c.keys.keep(c.held)
		c.held, c.serverKey = nil, nil // the cache's from here, not Reset's to clear
	}

	return nil
}

// Reset clears an exchange's state, keeping the username and password
func (c *ScramClient) Reset() {
	c.clientNonce = ""
	c.state = scramClientIdle
	c.handshakeUsername = ""
	c.authMessage = nil
	clear(c.serverKey)
	c.serverKey = nil
	c.held.clear()
	c.held = nil
	c.startTime = time.Time{}
}

// KeyCache keeps the keys a password derived for each server a client proved it
// to, so a login there again derives nothing: at most its bound of them, the one
// longest unused giving way, in memory alone. It is one password's: kept keys log
// in where they were kept whatever password a client holds. It is safe for
// concurrent use and is not copied.
type KeyCache struct {
	mu   sync.Mutex
	kept []*derivedKeys // the last used last
	n    int
}

// derivedKeys is what one password derived at one server's salt and cost
type derivedKeys struct {
	username             string
	salt                 []byte
	cost                 Cost
	clientKey, serverKey []byte
}

func (d *derivedKeys) clear() {
	if d != nil {
		clear(d.clientKey)
		clear(d.serverKey)
	}
}

func (d *derivedKeys) answers(username string, salt []byte, cost Cost) bool {
	return d.username == username && d.cost == cost && bytes.Equal(d.salt, salt)
}

// NewKeyCache keeps the keys of at most n servers; it panics without a bound
func NewKeyCache(n int) *KeyCache {
	if n < 1 {
		panic("auth: a key cache needs a bound")
	}
	return &KeyCache{n: n}
}

// Clear forgets every key, zeroed: for a password changed, or a user gone
func (k *KeyCache) Clear() {
	k.mu.Lock()
	defer k.mu.Unlock()
	for _, d := range k.kept {
		d.clear()
	}
	k.kept = nil
}

// take removes and returns the keys kept for a challenge, nil for none. Keys are
// tried once: only the server's proof has them kept again (keep), so a server
// whose password changed under one salt costs one failed login.
func (k *KeyCache) take(username string, salt []byte, cost Cost) *derivedKeys {
	if k == nil {
		return nil
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	for i, d := range k.kept {
		if d.answers(username, salt, cost) {
			k.kept = slices.Delete(k.kept, i, i+1)
			return d
		}
	}
	return nil
}

// keep takes d as the last used: in place of what it kept for the same
// challenge, which two clients at one server derive twice, and of the one
// longest unused where the cache is full.
func (k *KeyCache) keep(d *derivedKeys) {
	k.mu.Lock()
	defer k.mu.Unlock()
	drop := slices.IndexFunc(k.kept, func(o *derivedKeys) bool { return o.answers(d.username, d.salt, d.cost) })
	if drop < 0 && len(k.kept) >= k.n {
		drop = 0
	}
	if drop >= 0 {
		k.kept[drop].clear()
		k.kept = slices.Delete(k.kept, drop, drop+1)
	}
	k.kept = append(k.kept, d)
}

// ExchangeOption configures the proof step of one exchange, on either side.
// Nil options are ignored; a repeated WithChannelBinding keeps the last one.
type ExchangeOption func(*exchangeOptions)

type exchangeOptions struct {
	binding []byte
	bound   bool
}

// WithChannelBinding commits the proof to transport bytes both peers derive
// identically, e.g. SHA-256 of the server's leaf certificate (RFC 5929 style)
// or an RFC 9266 TLS exporter. A relay terminating TLS with any other
// certificate then fails the proof. Length must be 1..MaxChannelBindingLen.
func WithChannelBinding(data []byte) ExchangeOption {
	return func(o *exchangeOptions) {
		o.binding, o.bound = bytes.Clone(data), true
	}
}

// exchangeBinding is what the options bind to, nil for nothing. An empty binding
// is an error rather than "unbound", so a caller bug cannot silently downgrade.
func exchangeBinding(opts []ExchangeOption) ([]byte, error) {
	var o exchangeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if o.bound && (len(o.binding) == 0 || len(o.binding) > MaxChannelBindingLen) {
		return nil, ErrSCRAMChannelBinding
	}
	return o.binding, nil
}

// authMessage is what both proofs sign: the exchange's messages but the proof.
// Commas cannot occur in a name, base64 or a nonce, so no field runs into the
// next, and a bound message never reads as an unbound one.
func authMessage(username, clientNonce string, challenge ServerFirstMessage, binding []byte) []byte {
	b := make([]byte, 0, 256)
	b = append(append(b, "u="...), username...)
	b = append(append(b, ",n="...), clientNonce...)
	b = challenge.append(append(b, ','))
	if binding != nil {
		b = base64.StdEncoding.AppendEncode(append(b, ",c="...), binding)
	}
	return append(append(b, ",r="...), challenge.FullNonce...)
}

// The exchange's four messages, as JSON carries them
type ClientFirstRequest struct {
	Username    string `json:"username"`
	ClientNonce string `json:"client_nonce"`
}

type ServerFirstMessage struct {
	FullNonce    string `json:"full_nonce"`
	Salt         string `json:"salt"`
	ArgonTime    uint32 `json:"argon_time"`
	ArgonMemory  uint32 `json:"argon_memory"`
	ArgonThreads uint8  `json:"argon_threads"`
}

func (s ServerFirstMessage) Marshal() string { return string(s.append(nil)) }

func (s ServerFirstMessage) append(b []byte) []byte {
	b = append(append(b, "r="...), s.FullNonce...)
	b = append(append(b, ",s="...), s.Salt...)
	b = strconv.AppendUint(append(b, ",t="...), uint64(s.ArgonTime), 10)
	b = strconv.AppendUint(append(b, ",m="...), uint64(s.ArgonMemory), 10)
	return strconv.AppendUint(append(b, ",p="...), uint64(s.ArgonThreads), 10)
}

type ClientFinalRequest struct {
	FullNonce   string `json:"full_nonce"`
	ClientProof string `json:"client_proof"`
}

type ServerFinalMessage struct {
	ServerSignature string `json:"server_signature"`
	Username        string `json:"username,omitempty"`
}

func computeHMAC(key, message []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}
