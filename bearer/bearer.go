// Package bearer reads the opaque token a request presents, as a Bearer
// credential or in a cookie, and makes the cookie a page keeps one in. It
// reads auth's opaque tokens only (token.Valid): another credential, a JWT,
// goes through auth.ParseBearerToken. It is the module's one import of
// net/http, so a client that brings its own HTTP links none of it.
package bearer

import (
	"errors"
	"net/http"
	"strings"
	"time"

	"github.com/lixenwraith/auth"
	"github.com/lixenwraith/auth/token"
)

var (
	// ErrNoToken is a request that shows no token: anonymous, where a route allows it
	ErrNoToken = errors.New("bearer: no token")
	// ErrBadToken is a request that shows one no issuer made, or shows it
	// twice: refused, never read as anonymous
	ErrBadToken = errors.New("bearer: malformed or ambiguous token")
)

// Token is the token r presents: the Bearer credential, else the cookie
// named, where a name is given. A Bearer credential is never passed over for
// the cookie; another scheme, such as a proxy's Basic, leaves the cookie in
// charge. Two Authorization headers, or two cookies of the name, are refused.
func Token(r *http.Request, cookie string) (string, error) {
	switch headers := r.Header.Values("Authorization"); {
	case len(headers) > 1:
		return "", ErrBadToken
	case len(headers) == 1:
		if scheme, _, _ := strings.Cut(headers[0], " "); strings.EqualFold(scheme, "Bearer") {
			shown, err := auth.ParseBearerToken(headers[0])
			if err != nil || !token.Valid(shown) {
				return "", ErrBadToken
			}
			return shown, nil
		}
	}
	if cookie == "" {
		return "", ErrNoToken
	}
	switch held := r.CookiesNamed(cookie); {
	case len(held) == 0:
		return "", ErrNoToken
	case len(held) > 1 || !token.Valid(held[0].Value):
		return "", ErrBadToken
	default:
		return held[0].Value, nil
	}
}

// Cookie carries a token as a page holds it: unreadable by script, sent over
// TLS alone and same-site strictly, for keep at least. An empty value clears
// it, under the same name and path or the browser keeps the old one. A path
// of "" sets none: the cookie then covers the directory it was set from.
func Cookie(name, path, value string, keep time.Duration) *http.Cookie {
	age := -1
	if value != "" {
		age = max(1, int((keep+time.Second-1)/time.Second))
	}
	return &http.Cookie{Name: name, Value: value, Path: path, MaxAge: age,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode}
}
