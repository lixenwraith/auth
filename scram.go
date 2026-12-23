package auth

import (
	"bytes"
	"container/list"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	known := (&Credential{}).Export()
	var unknown []string
	for key := range data {
		if _, ok := known[key]; !ok {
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

	saltStr, ok := data["salt"].(string)
	if !ok {
		return nil, ErrCredMissingSalt
	}
	salt, err := decodeBase64(saltStr, base64.StdEncoding, MaxArgonSaltLen)
	if err != nil {
		return nil, ErrCredInvalidSalt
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

	storedKeyStr, ok := data["stored_key"].(string)
	if !ok {
		return nil, ErrCredMissingStoredKey
	}
	storedKey, err := decodeBase64(storedKeyStr, base64.StdEncoding, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCredInvalidStoredKey, err)
	}

	serverKeyStr, ok := data["server_key"].(string)
	if !ok {
		return nil, ErrCredMissingServerKey
	}
	serverKey, err := decodeBase64(serverKeyStr, base64.StdEncoding, sha256.Size)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCredInvalidServerKey, err)
	}

	c := &Credential{
		Username: username, Salt: salt,
		ArgonTime: uint32(t), ArgonMemory: uint32(m), ArgonThreads: uint8(p),
		StoredKey: storedKey, ServerKey: serverKey,
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return c, nil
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
	return new(KDF).NewCredential(username, password, opts...)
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
	return new(KDF).DeriveCredential(username, password, salt, time, memory, threads)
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
	fullNonce   string
	credential  *Credential
	createdAt   time.Time
	verifying   atomic.Int32  // set while a proof is checked, so no second one is
	place       *list.Element // in ScramServer.order
}

// ScramServer holds the credentials and the handshakes in flight. It is safe
// for concurrent use; Stop ends it.
type ScramServer struct {
	credentials   map[string]*Credential
	handshakes    map[string]*handshake
	order         *list.List // oldest first: one timeout makes creation order expiry order
	decoyKey      []byte     // HMAC key for stable decoy salts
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
		credentials: make(map[string]*Credential), handshakes: make(map[string]*handshake), order: list.New(),
		decoyKey: append([]byte(nil), key...), serverLimits: limits,
		cleanupTicker: time.NewTicker(ScramCleanupInterval), cleanupStop: make(chan struct{}),
	}
	go s.cleanupLoop()
	return s, nil
}

// decoySalt is the salt an unknown username is shown, the same each time
func (s *ScramServer) decoySalt(username string) []byte {
	n := len(s.decoyTemplate.Salt)
	if n < 16 {
		n = DefaultArgonSaltLen
	}
	out := make([]byte, 0, n)
	for i := 0; len(out) < n; i++ {
		out = append(out, computeHMAC(s.decoyKey, fmt.Appendf(nil, "auth/scram/decoy|%s|%d", username, i))...)
	}
	return out[:n]
}

// Stop discards credentials and handshakes and refuses further authentication
func (s *ScramServer) Stop() {
	s.stopOnce.Do(func() {
		s.mu.Lock()
		s.refused = ErrSCRAMStopped
		clear(s.handshakes)
		s.order.Init()
		clear(s.credentials)
		clear(s.decoyKey)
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
	for e := s.order.Front(); e != nil; {
		h := e.Value.(*handshake)
		if !h.createdAt.Before(cutoff) {
			return
		}
		e = e.Next()
		if h.verifying.Load() == 0 {
			s.dropLocked(h)
		}
	}
}

// dropOldestLocked makes room in a full table; false when every handshake is
// being verified. Caller holds s.mu.
func (s *ScramServer) dropOldestLocked() bool {
	for e := s.order.Front(); e != nil; e = e.Next() {
		if h := e.Value.(*handshake); h.verifying.Load() == 0 {
			s.dropLocked(h)
			return true
		}
	}
	return false
}

func (s *ScramServer) dropLocked(h *handshake) {
	delete(s.handshakes, h.fullNonce)
	s.order.Remove(h.place)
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

	serverNonce := rand.Text()
	fullNonce := clientNonce + serverNonce

	// Do the decoy work for known users as well, reducing first-message timing
	// differences. Uniform response profiles and application rate limits remain
	// necessary; this is not a constant-time network service.
	t := s.decoyTemplate
	if t.ArgonTime == 0 {
		t.ArgonTime, t.ArgonMemory, t.ArgonThreads = DefaultArgonTime, DefaultArgonMemory, DefaultArgonThreads
	}
	cred := &Credential{
		Username: username, Salt: s.decoySalt(username),
		ArgonTime: t.ArgonTime, ArgonMemory: t.ArgonMemory, ArgonThreads: t.ArgonThreads,
		StoredKey: make([]byte, sha256.Size), ServerKey: make([]byte, sha256.Size),
	}
	if registered, exists := s.credentials[username]; exists {
		cred = registered
	}
	h := &handshake{username: username, clientNonce: clientNonce, fullNonce: fullNonce, credential: cred, createdAt: now}
	h.place = s.order.PushBack(h)
	s.handshakes[fullNonce] = h
	return ServerFirstMessage{
		FullNonce: fullNonce, Salt: base64.StdEncoding.EncodeToString(cred.Salt),
		ArgonTime: cred.ArgonTime, ArgonMemory: cred.ArgonMemory, ArgonThreads: cred.ArgonThreads,
	}, nil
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
		if s.handshakes[fullNonce] == state {
			s.dropLocked(state)
		}
		s.mu.Unlock()
	}()

	if time.Since(state.createdAt) > s.timeout {
		return ServerFinalMessage{}, ErrSCRAMTimeout
	}

	if len(clientProof) > base64.StdEncoding.EncodedLen(sha256.Size) {
		return ServerFinalMessage{}, ErrSCRAMInvalidProofLen
	}
	clientProofBytes, err := decodeBase64(clientProof, base64.StdEncoding, sha256.Size+1)
	if err != nil {
		return ServerFinalMessage{}, ErrSCRAMInvalidProof
	}

	clientFirstBare := fmt.Sprintf("u=%s,n=%s", state.username, state.clientNonce)
	serverFirst := ServerFirstMessage{
		FullNonce:    state.fullNonce,
		Salt:         base64.StdEncoding.EncodeToString(state.credential.Salt),
		ArgonTime:    state.credential.ArgonTime,
		ArgonMemory:  state.credential.ArgonMemory,
		ArgonThreads: state.credential.ArgonThreads,
	}
	clientFinalBare := binding + "r=" + fullNonce
	authMessage := clientFirstBare + "," + serverFirst.Marshal() + "," + clientFinalBare

	clientSignature := computeHMAC(state.credential.StoredKey, []byte(authMessage))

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
	serverSignature := computeHMAC(state.credential.ServerKey, []byte(authMessage))

	return ServerFinalMessage{
		ServerSignature: base64.StdEncoding.EncodeToString(serverSignature),
		Username:        state.username,
	}, nil
}

// AddCredential validates and copies a credential. Replacing one invalidates
// that user's pending handshakes. The caller may reuse its slices after return.
// The first one sets the profile every later one shares, for the server's life.
func (s *ScramServer) AddCredential(cred *Credential) error {
	if err := cred.Validate(); err != nil {
		return err
	}
	copy := *cred
	copy.Salt = append([]byte(nil), cred.Salt...)
	copy.StoredKey = append([]byte(nil), cred.StoredKey...)
	copy.ServerKey = append([]byte(nil), cred.ServerKey...)
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.refused != nil {
		return s.refused
	}
	t := &s.decoyTemplate
	if t.ArgonTime != 0 && !t.SameProfile(&copy) {
		return ErrSCRAMCredentialProfile
	}
	s.invalidateHandshakesLocked(copy.Username)
	s.credentials[copy.Username] = &copy
	if t.ArgonTime == 0 {
		s.decoyTemplate = Credential{
			Salt: make([]byte, len(copy.Salt)), ArgonTime: copy.ArgonTime,
			ArgonMemory: copy.ArgonMemory, ArgonThreads: copy.ArgonThreads,
		}
	}
	return nil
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
func (s *ScramServer) RemoveCredential(username string) {
	s.mu.Lock()
	defer s.mu.Unlock()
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
	authMessage       string
	serverKey         []byte
	startTime         time.Time
	floor, ceiling    Cost // the band a challenge is held to; the floor's lanes are 1
	ceilingGiven      bool
	kdf               *KDF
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

// WithKDF has the client derive in k's memory: a process of many clients that
// share one spends one derivation's memory, however many log in at once
func WithKDF(k *KDF) ScramClientOption {
	return func(c *ScramClient) {
		if k != nil {
			c.kdf = k
		}
	}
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
		kdf:      new(KDF),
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
	salt, err := decodeBase64(msg.Salt, base64.StdEncoding, MaxArgonSaltLen)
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

	saltedPassword := c.kdf.derive(c.Password, salt, cost, DefaultArgonKeyLen)
	defer clear(saltedPassword)

	clientKey := computeHMAC(saltedPassword, []byte("Client Key"))
	defer clear(clientKey)
	serverKey := computeHMAC(saltedPassword, []byte("Server Key"))
	storedKey := sha256.Sum256(clientKey)

	clientFirstBare := fmt.Sprintf("u=%s,n=%s", c.handshakeUsername, c.clientNonce)
	clientFinalBare := binding + "r=" + msg.FullNonce
	c.authMessage = clientFirstBare + "," + msg.Marshal() + "," + clientFinalBare

	clientSignature := computeHMAC(storedKey[:], []byte(c.authMessage))
	clientProof := make([]byte, len(clientKey))
	subtle.XORBytes(clientProof, clientKey, clientSignature)

	c.serverKey = serverKey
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

	expectedSig := computeHMAC(c.serverKey, []byte(c.authMessage))

	receivedSig, err := decodeBase64(msg.ServerSignature, base64.StdEncoding, sha256.Size)
	if err != nil {
		return ErrSCRAMServerAuthFailed
	}

	if subtle.ConstantTimeCompare(expectedSig, receivedSig) != 1 {
		return ErrSCRAMServerAuthFailed
	}

	return nil
}

// Reset clears an exchange's state, keeping the username and password
func (c *ScramClient) Reset() {
	c.clientNonce = ""
	c.state = scramClientIdle
	c.handshakeUsername = ""
	c.authMessage = ""
	clear(c.serverKey)
	c.serverKey = nil
	c.startTime = time.Time{}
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

// exchangeBinding renders the client-final-bare prefix. An empty binding is an
// error rather than "unbound", so a caller bug cannot silently downgrade.
// Commas cannot occur in base64 or nonces, so the two forms never collide.
func exchangeBinding(opts []ExchangeOption) (string, error) {
	var o exchangeOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&o)
		}
	}
	if !o.bound {
		return "", nil
	}
	if len(o.binding) == 0 || len(o.binding) > MaxChannelBindingLen {
		return "", ErrSCRAMChannelBinding
	}
	return "c=" + base64.StdEncoding.EncodeToString(o.binding) + ",", nil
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

func (s ServerFirstMessage) Marshal() string {
	return fmt.Sprintf("r=%s,s=%s,t=%d,m=%d,p=%d",
		s.FullNonce, s.Salt, s.ArgonTime, s.ArgonMemory, s.ArgonThreads)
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
