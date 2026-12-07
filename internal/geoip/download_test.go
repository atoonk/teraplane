package geoip

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

func TestDownloadURLs(t *testing.T) {
	aug := time.Date(2026, 8, 15, 0, 0, 0, 0, time.UTC)
	cases := []struct {
		req  DownloadRequest
		want string
	}{
		{DownloadRequest{Provider: ProviderDBIP, Now: aug},
			"https://download.db-ip.com/free/dbip-country-lite-2026-08.mmdb.gz"},
		{DownloadRequest{Provider: ProviderDBIP, ASN: true, Now: aug},
			"https://download.db-ip.com/free/dbip-asn-lite-2026-08.mmdb.gz"},
		{DownloadRequest{Provider: ProviderIPinfo, Token: "TOK"},
			"https://ipinfo.io/data/ipinfo_lite.mmdb?token=TOK"},
	}
	for _, c := range cases {
		got, err := URLFor(c.req)
		if err != nil {
			t.Errorf("%v: %v", c.req.Provider, err)
			continue
		}
		if got != c.want {
			t.Errorf("%v: got %s want %s", c.req.Provider, got, c.want)
		}
	}
}

// A credential the provider requires is checked before the fetch, and the
// error names the flag rather than failing at the HTTP layer.
func TestDownloadCredentialErrors(t *testing.T) {
	if _, err := URLFor(DownloadRequest{Provider: ProviderIPinfo}); err == nil {
		t.Error("ipinfo without a token should error")
	}
	if _, err := URLFor(DownloadRequest{Provider: "nope"}); err == nil {
		t.Error("unknown provider should error")
	}
}

// A transport failure must not leak the IPinfo token. net/http wraps the full
// URL — token and all — into a *url.Error; the fetch error the API and teractl
// surface must carry the cause, not the credential.
func TestFetchErrorHidesToken(t *testing.T) {
	const secret = "s3cr3t-token-value"
	orig := httpDo
	defer func() { httpDo = orig }()
	httpDo = func(r *http.Request) (*http.Response, error) {
		// Reproduce what net/http does: a *url.Error carrying the request URL.
		return nil, &url.Error{Op: "Get", URL: r.URL.String(), Err: errors.New("dial tcp: connection refused")}
	}
	_, _, err := Download(DownloadRequest{Provider: ProviderIPinfo, Token: secret, Dest: t.TempDir() + "/x.mmdb"})
	if err == nil {
		t.Fatal("expected a fetch error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the token leaked into the error: %v", err)
	}
	if !strings.Contains(err.Error(), "connection refused") {
		t.Errorf("the underlying cause was lost: %v", err)
	}
}

// RedactURL removes the token wherever it sits.
func TestRedactURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"https://ipinfo.io/data/ipinfo_lite.mmdb?token=abc123", "https://ipinfo.io/data/ipinfo_lite.mmdb?token=REDACTED"},
		{"https://ipinfo.io/x?token=abc&other=1", "https://ipinfo.io/x?token=REDACTED&other=1"},
		{"https://download.db-ip.com/free/dbip-country-lite-2026-08.mmdb.gz", "https://download.db-ip.com/free/dbip-country-lite-2026-08.mmdb.gz"},
	} {
		if got := RedactURL(tc.in); got != tc.want {
			t.Errorf("RedactURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

// A token that makes the URL unparseable must not leak either. http.NewRequest
// runs url.Parse, which on a bad byte returns a *url.Error carrying the full
// URL — this is the one download error path the redaction fix originally missed.
func TestMalformedTokenHidesToken(t *testing.T) {
	const secret = "MY-SECRET-TOKEN"
	// A DEL control character makes url.Parse fail; the recognizable secret
	// sits contiguously before it.
	_, _, err := Download(DownloadRequest{Provider: ProviderIPinfo, Token: secret + "\x7f", Dest: t.TempDir() + "/x.mmdb"})
	if err == nil {
		t.Fatal("expected a URL-parse error")
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("the token leaked into the error: %v", err)
	}
}
