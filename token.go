package auth

import "strings"

// MaxTokenLen bounds, in bytes, the credential ParseBearerToken accepts.
const MaxTokenLen = 16 * 1024

// b64token marks what RFC 6750 makes a token of, but for the '=' that may end one
var b64token = func() (marked [256]bool) {
	for _, c := range []byte("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~+/") {
		marked[c] = true
	}
	return marked
}()

// ParseBearerToken parses an RFC 6750 Bearer authorization value. The scheme is
// case-insensitive; tokens must use the b64token alphabet and contain no spaces.
// Parsing does not validate the token's signature or grant authorization.
func ParseBearerToken(header string) (string, error) {
	// Bound before scanning, including an allowance for separator spaces.
	if len(header) > MaxTokenLen+16 {
		return "", ErrTokenTooLong
	}
	scheme, token, ok := strings.Cut(header, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return "", ErrAuthInvalidBearerFormat
	}
	token = strings.TrimLeft(token, " ")
	if token == "" {
		return "", ErrAuthEmptyBearerToken
	}
	if len(token) > MaxTokenLen {
		return "", ErrTokenTooLong
	}
	unpadded := strings.TrimRight(token, "=")
	if unpadded == "" {
		return "", ErrAuthInvalidBearerFormat
	}
	for i := range len(unpadded) {
		if !b64token[unpadded[i]] {
			return "", ErrAuthInvalidBearerFormat
		}
	}
	return token, nil
}
