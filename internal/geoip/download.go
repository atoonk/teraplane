package geoip

import (
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// Downloading databases (plan "Geo-IP matching"). Finding the right URL is the
// thing that actually stops people, so this holds the URL shapes for the three
// free providers and does the fetch-verify-swap safely: a download that fails
// for any reason must never leave a half-written file or disturb a database the
// router is already serving.

// Provider is a source of free geo data.
type Provider string

const (
	ProviderDBIP   Provider = "dbip"   // no credentials, CC-BY
	ProviderIPinfo Provider = "ipinfo" // token; one file carries country + ASN
)

// maxDownloadBytes caps the decompressed size a fetch will write to disk. The
// largest real free database (IPinfo Lite, both families) is around 25 MB; 512
// MB is far above that and far below "fills the root partition", so it bounds a
// streaming wrong-URL or a gzip bomb without rejecting any legitimate file.
const maxDownloadBytes = 512 << 20 // 512 MiB

// DownloadRequest describes one fetch.
type DownloadRequest struct {
	Provider Provider
	// Which database. DB-IP ships these separately; for IPinfo both are the
	// same single file, so either value fetches it.
	ASN bool

	// Token is IPinfo's credential. DB-IP needs none.
	Token string

	// Dest is where the verified file lands. When empty the caller supplies a
	// default under the state directory.
	Dest string

	// Now is the clock, injected so the DB-IP month arithmetic is testable.
	Now time.Time
}

// URLFor returns the download URL for a request, without fetching. This is
// what `-dry-run` prints, and finding this URL is the friction the whole
// command exists to remove.
func URLFor(req DownloadRequest) (string, error) {
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	switch req.Provider {
	case ProviderDBIP:
		db := "country"
		if req.ASN {
			db = "asn"
		}
		return fmt.Sprintf("https://download.db-ip.com/free/dbip-%s-lite-%s.mmdb.gz",
			db, now.Format("2006-01")), nil
	case ProviderIPinfo:
		if req.Token == "" {
			return "", fmt.Errorf("ipinfo needs -token (get a free token at ipinfo.io)")
		}
		return "https://ipinfo.io/data/ipinfo_lite.mmdb?token=" + req.Token, nil
	}
	return "", fmt.Errorf("unknown provider %q (dbip | ipinfo)", req.Provider)
}

// DownloadWithFallback is Download, but for DB-IP it tries the current month
// and then the previous one: early in a month the new file may not be
// published yet, and a plain "HTTP 404" would be a baffling thing to hand an
// operator who did nothing wrong.
func DownloadWithFallback(req DownloadRequest) (string, int64, error) {
	url, n, err := Download(req)
	if err == nil || req.Provider != ProviderDBIP {
		return url, n, err
	}
	now := req.Now
	if now.IsZero() {
		now = time.Now().UTC()
	}
	req.Now = now.AddDate(0, -1, 0)
	return Download(req)
}

// httpDo is the injection point for tests; production uses http.DefaultClient.
var httpDo = func(r *http.Request) (*http.Response, error) {
	return (&http.Client{Timeout: 5 * time.Minute}).Do(r)
}

// Download fetches, decompresses, VERIFIES, and atomically installs a database,
// returning the URL used and the bytes written. The verify-before-install is
// the safety: the file only replaces whatever is at Dest once it has been
// confirmed to open as the expected kind of MMDB, so a truncated or wrong-URL
// download can never take the running database out.
func Download(req DownloadRequest) (url string, n int64, err error) {
	url, err = URLFor(req)
	if err != nil {
		return "", 0, err
	}
	if req.Dest == "" {
		return url, 0, fmt.Errorf("no destination path")
	}

	hreq, err := http.NewRequest("GET", url, nil)
	if err != nil {
		// NewRequest runs url.Parse, which on a malformed URL returns a
		// *url.Error rendering the FULL url — token and all. Scrub it, like the
		// httpDo error below: a bad token must not echo back into an error.
		return url, 0, scrubURLError(err)
	}
	resp, err := httpDo(hreq)
	if err != nil {
		return url, 0, fmt.Errorf("fetch %s: %w", providerHost(url), scrubURLError(err))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return url, 0, fmt.Errorf("fetch %s: HTTP %d %s", providerHost(url), resp.StatusCode, http.StatusText(resp.StatusCode))
	}

	// Write the decompressed bytes to a temp file NEXT TO the destination, so
	// the final rename is atomic (same filesystem).
	dir := filepath.Dir(req.Dest)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return url, 0, err
	}
	tmp, err := os.CreateTemp(dir, ".geoip-*.tmp")
	if err != nil {
		return url, 0, err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // harmless if it was renamed away

	body, err := decompressor(url, resp.Body)
	if err != nil {
		tmp.Close()
		return url, 0, err
	}
	// Cap the write. Without this a wrong URL that streams (or a compromised
	// mirror serving a gzip bomb) fills the state partition — which usually is
	// the root filesystem — before the MMDB verify below ever runs, taking the
	// log, the rollback ring and the commit path down with it. A real
	// country+ASN database is a few tens of MB; the ceiling is generous.
	n, err = io.Copy(tmp, io.LimitReader(body, maxDownloadBytes+1))
	if cerr := tmp.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return url, 0, fmt.Errorf("write %s: %w", tmpName, err)
	}
	if n > maxDownloadBytes {
		return url, 0, fmt.Errorf("fetch %s: file exceeds %d bytes, refusing it "+
			"(a geo database is far smaller; the server may be misconfigured or hostile)",
			providerHost(url), maxDownloadBytes)
	}

	// A geo database is public data, not a secret; CreateTemp's 0600 would
	// stop an operator reading it as themselves.
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return url, 0, err
	}

	// Verify before installing: it must open as an MMDB. This is what stops a
	// Cloudflare error page or a truncated transfer from replacing a working
	// database.
	db, err := Open(tmpName)
	if err != nil {
		return url, 0, fmt.Errorf("downloaded file is not a valid geo database: %w", err)
	}
	db.Close()

	if err := os.Rename(tmpName, req.Dest); err != nil {
		return url, 0, fmt.Errorf("install %s: %w", req.Dest, err)
	}
	return url, n, nil
}

// scrubURLError strips the request URL out of a transport error. net/http
// builds a *url.Error whose Error() prints the full URL — including the IPinfo
// token in the query string — and that error is wrapped into the message the
// API and teractl show, defeating providerHost's redaction one line up. Its
// Err field is the underlying cause (dial/TLS/timeout) with no URL in it, so
// unwrapping keeps the real reason and loses the secret. Anything that is not a
// *url.Error is redacted as a string belt-and-braces.
func scrubURLError(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) && ue.Err != nil {
		return ue.Err
	}
	return errors.New(RedactURL(err.Error()))
}

// decompressor wraps the body for the compression the URL implies. DB-IP is a
// plain gzip of the mmdb; IPinfo serves the raw mmdb.
func decompressor(url string, body io.Reader) (io.Reader, error) {
	switch {
	case strings.Contains(url, ".gz"):
		return gzip.NewReader(body)
	default:
		return body, nil // IPinfo: raw .mmdb
	}
}

// DefaultFileName is where a provider's database lands when the operator names
// no path. The provider is in the name because a box may hold more than one,
// and "which file is this?" should not require opening it.
func DefaultFileName(req DownloadRequest) string {
	switch req.Provider {
	case ProviderIPinfo:
		return "ipinfo-lite.mmdb" // one file, both attributes
	default:
		if req.ASN {
			return "dbip-asn-lite.mmdb"
		}
		return "dbip-country-lite.mmdb"
	}
}

// RedactURL strips a credential out of a URL for display. IPinfo carries the
// token as a query parameter, so the URL that fetched the file is not a thing
// to hand back in an API response or write to a log.
func RedactURL(url string) string {
	i := strings.Index(url, "token=")
	if i < 0 {
		return url
	}
	end := strings.IndexByte(url[i:], '&')
	if end < 0 {
		return url[:i] + "token=REDACTED"
	}
	return url[:i] + "token=REDACTED" + url[i+end:]
}

func providerHost(url string) string {
	u := strings.TrimPrefix(strings.TrimPrefix(url, "https://"), "http://")
	if i := strings.IndexByte(u, '/'); i >= 0 {
		return u[:i]
	}
	return u
}
