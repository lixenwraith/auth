package bearer

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lixenwraith/auth/token"
)

const name = "sign_in"

func request(authorization []string, cookies ...string) *http.Request {
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	for _, a := range authorization {
		r.Header.Add("Authorization", a)
	}
	for _, c := range cookies {
		r.Header.Add("Cookie", c)
	}
	return r
}

// A request presents its token as a Bearer credential or else in the cookie,
// and a Bearer credential shown is never passed over for the cookie
func TestTokenIsTheBearerElseTheCookie(t *testing.T) {
	shown, _ := token.New()
	held, _ := token.New()
	for _, tc := range []struct {
		what    string
		r       *http.Request
		cookie  string
		want    string
		wantErr error
	}{
		{"a bearer", request([]string{"Bearer " + shown}), name, shown, nil},
		{"a bearer in another case", request([]string{"bEaReR " + shown}), "", shown, nil},
		{"a cookie", request(nil, name+"="+held), name, held, nil},
		{"a bearer beside a cookie", request([]string{"Bearer " + shown}, name+"="+held), name, shown, nil},
		{"a cookie among others", request(nil, "theme=dark; "+name+"="+held+"; other=1"), name, held, nil},
		{"nothing", request(nil), name, "", ErrNoToken},
		{"a cookie where none is read", request(nil, name+"="+held), "", "", ErrNoToken},
		{"another cookie", request(nil, "other="+held), name, "", ErrNoToken},
		{"a malformed bearer beside a cookie", request([]string{"Bearer"}, name+"="+held), name, "", ErrBadToken},
		{"a misshapen bearer beside a cookie", request([]string{"Bearer abc"}, name+"="+held), name, "", ErrBadToken},
		{"a misshapen cookie", request(nil, name+"="+held+"A"), name, "", ErrBadToken},
		{"an empty cookie", request(nil, name+"="), name, "", ErrBadToken},
	} {
		got, err := Token(tc.r, tc.cookie)
		if got != tc.want || !errors.Is(err, tc.wantErr) || (err == nil) != (tc.wantErr == nil) {
			t.Errorf("%s: %q, %v", tc.what, got, err)
		}
	}
}

// Another scheme beside the cookie, a proxy's own Basic, leaves the cookie
// in charge, and without a cookie shows no token
func TestAnotherSchemeLeavesTheCookieInCharge(t *testing.T) {
	held, _ := token.New()
	if got, err := Token(request([]string{"Basic dXNlcjpwYXNz"}, name+"="+held), name); err != nil || got != held {
		t.Fatalf("Basic beside a cookie: %q, %v", got, err)
	}
	if _, err := Token(request([]string{"Basic dXNlcjpwYXNz"}), name); !errors.Is(err, ErrNoToken) {
		t.Fatalf("Basic alone: %v", err)
	}
}

// A request that shows its token twice is refused: the one a proxy read and
// the one this server reads may differ, and a cookie set from a sibling host
// rides in front of the site's own
func TestATokenShownTwiceIsRefused(t *testing.T) {
	a, _ := token.New()
	b, _ := token.New()
	for what, r := range map[string]*http.Request{
		"two bearers":              request([]string{"Bearer " + a, "Bearer " + b}),
		"a bearer and a basic":     request([]string{"Basic dXNlcjpwYXNz", "Bearer " + a}),
		"two cookies":              request(nil, name+"="+a+"; "+name+"="+b),
		"two cookie headers":       request(nil, name+"="+a, name+"="+b),
		"the same cookie repeated": request(nil, name+"="+a+"; "+name+"="+a),
	} {
		if got, err := Token(r, name); !errors.Is(err, ErrBadToken) || got != "" {
			t.Errorf("%s: %q, %v", what, got, err)
		}
	}
}

// The cookie a page holds its token in is unreadable by script, sent over TLS
// alone and same-site strictly; clearing it names the same path
func TestCookieIsHeldByThePageAlone(t *testing.T) {
	value, _ := token.New()
	set := Cookie(name, "/vif/", value, 30*24*time.Hour)
	if err := set.Valid(); err != nil {
		t.Fatal(err)
	}
	want := name + "=" + value + "; Path=/vif/; Max-Age=2592000; HttpOnly; Secure; SameSite=Strict"
	if got := set.String(); got != want {
		t.Fatalf("set:   %s\nwant: %s", got, want)
	}
	if got := Cookie(name, "/vif/", "", 0).String(); got != name+"=; Path=/vif/; Max-Age=0; HttpOnly; Secure; SameSite=Strict" {
		t.Fatalf("clear: %s", got)
	}
	if got := Cookie(name, "", value, time.Minute).String(); strings.Contains(got, "Path") || strings.Contains(got, "Domain") || strings.Contains(got, "Expires") {
		t.Fatalf("no path asked: %s", got)
	}
	// under a second the cookie still names an age: without one a browser keeps it until it closes
	if got := Cookie(name, "", value, time.Millisecond).MaxAge; got != 1 {
		t.Fatalf("Max-Age of a millisecond: %d", got)
	}
	r := request(nil, set.Name+"="+set.Value)
	if got, err := Token(r, name); err != nil || got != value {
		t.Fatalf("the cookie read back: %q, %v", got, err)
	}
}

// No other package of the module links net/http: a client that brings its own
// HTTP, a page above all, takes the tokens and the login without it
func TestOnlyThisPackageLinksNetHTTP(t *testing.T) {
	out, err := exec.Command("go", "list", "-f", `{{.ImportPath}} {{join .Deps " "}}`, "github.com/lixenwraith/auth/...").CombinedOutput()
	if err != nil {
		t.Fatalf("go list: %v\n%s", err, out)
	}
	seen := 0
	for line := range strings.Lines(string(out)) {
		pkg, deps, _ := strings.Cut(strings.TrimSpace(line), " ")
		seen++
		if links := slices.Contains(strings.Fields(deps), "net/http"); links != (pkg == "github.com/lixenwraith/auth/bearer") {
			t.Errorf("%s links net/http: %v", pkg, links)
		}
	}
	if seen < 2 {
		t.Fatalf("go list named %d packages", seen)
	}
}

// Whatever a request's headers hold, a token returned is one an issuer could
// have made, and nothing panics
func FuzzToken(f *testing.F) {
	good, _ := token.New()
	f.Add("Bearer "+good, name+"="+good)
	f.Add("Basic x", name+"=x; "+name+"=y")
	f.Add("", "")
	f.Fuzz(func(t *testing.T, authorization, cookie string) {
		r := httptest.NewRequest(http.MethodGet, "/", nil)
		r.Header["Authorization"] = []string{authorization}
		r.Header["Cookie"] = []string{cookie}
		got, err := Token(r, name)
		if (err == nil) != token.Valid(got) {
			t.Fatalf("Token = %q, %v", got, err)
		}
	})
}
