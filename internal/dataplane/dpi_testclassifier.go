package dataplane

import "strings"

// The built-in deterministic classifier (docs/DESIGN-DPI.md §4.4, decision
// D11). It exists for one reason: policy behaviour must be testable without
// nDPI in the binary and without depending on an evolving external
// classification database.
//
// It is deliberately trivial — a TLS SNI reader and a plain-text HTTP Host
// reader, matching configured suffixes and nothing else. That is not a
// limitation to be fixed later; it is the point. Anything richer would become
// a second DPI engine that has to be maintained, and the tests that use it
// would start proving things about it rather than about Teraplane.
//
// Real classification is nDPI behind the same interface (internal/ndpi).

// TestClassifier maps hostname suffixes to application names.
type TestClassifier struct {
	// suffixes maps a hostname suffix (".bench.test") to an application name.
	suffixes map[string]string
	names    []string
	reg      *AppRegistry
	flows    map[ClassifierFlow]*testFlow
	next     ClassifierFlow
}

type testFlow struct {
	host string
	seen int
}

// NewTestClassifier builds a classifier that names traffic by hostname suffix:
//
//	NewTestClassifier(map[string]string{".bench.test": "TeraplaneBench"})
func NewTestClassifier(suffixes map[string]string) *TestClassifier {
	c := &TestClassifier{
		suffixes: map[string]string{},
		flows:    map[ClassifierFlow]*testFlow{},
		next:     1,
	}
	seen := map[string]bool{}
	for suf, name := range suffixes {
		c.suffixes[strings.ToLower(suf)] = name
		if !seen[name] {
			seen[name] = true
			c.names = append(c.names, name)
		}
	}
	return c
}

func (c *TestClassifier) Catalog() []AppEntry {
	out := make([]AppEntry, 0, len(c.names)+1)
	// A carrying protocol, so master/app behave as they do with a real engine.
	out = append(out, AppEntry{ExternalID: 1, Name: "TLS", Category: "Web"})
	for i, n := range c.names {
		out = append(out, AppEntry{ExternalID: uint16(2 + i), Name: n, Category: "Test"})
	}
	return out
}

func (c *TestClassifier) Bind(r *AppRegistry) { c.reg = r }

func (c *TestClassifier) NewFlow() ClassifierFlow {
	h := c.next
	c.next++
	c.flows[h] = &testFlow{}
	return h
}

func (c *TestClassifier) Free(cf ClassifierFlow) { delete(c.flows, cf) }
func (c *TestClassifier) Close()                 {}

// Feed looks for a hostname in the payload: a TLS ClientHello's SNI extension,
// or an HTTP Host header. Anything else is not progress.
func (c *TestClassifier) Feed(cf ClassifierFlow, l3 []byte, tsMillis uint64, toServer, seenHandshake bool) Verdict {
	f := c.flows[cf]
	if f == nil {
		return Verdict{}
	}
	f.seen++
	payload, ok := testPayload(l3)
	if !ok || len(payload) == 0 {
		return Verdict{}
	}
	host := sniOf(payload)
	if host == "" {
		host = httpHostOf(payload)
	}
	if host == "" {
		return Verdict{}
	}
	f.host = host
	lower := strings.ToLower(host)
	tls, _ := c.reg.Lookup("TLS")
	for suf, name := range c.suffixes {
		if strings.HasSuffix(lower, suf) {
			app, _ := c.reg.Lookup(name)
			return Verdict{App: app, Master: tls, Final: true, Progress: true, Host: host}
		}
	}
	// A hostname we do not recognize: the carrying protocol is still known,
	// which is exactly the app-versus-master distinction a real engine makes.
	return Verdict{App: AppUnknown, Master: tls, Final: true, Progress: true, Host: host}
}

func (c *TestClassifier) Giveup(cf ClassifierFlow) Verdict {
	f := c.flows[cf]
	if f == nil {
		return Verdict{}
	}
	return Verdict{Host: f.host}
}

// testPayload returns the L4 payload of a TCP/UDP packet, either family. The
// real classifier (nDPI) dissects both, so this one must too — otherwise IPv6
// policy tests would pass vacuously by classifying nothing.
func testPayload(l3 []byte) ([]byte, bool) {
	if len(l3) < 20 {
		return nil, false
	}
	if l3[0]>>4 == 6 {
		if len(l3) < 40 {
			return nil, false
		}
		// No extension-header walk: the generator of these test packets never
		// emits one, and a test classifier that grew a parser would start
		// being the thing under test.
		return testL4Payload(l3, 40, l3[6])
	}
	if l3[0]>>4 != 4 {
		return nil, false
	}
	ihl := int(l3[0]&0x0f) * 4
	if ihl < 20 || len(l3) < ihl {
		return nil, false
	}
	return testL4Payload(l3, ihl, l3[9])
}

func testL4Payload(l3 []byte, off int, proto byte) ([]byte, bool) {
	switch proto {
	case protoTCP:
		if len(l3) < off+20 {
			return nil, false
		}
		start := off + int(l3[off+12]>>4)*4
		if start > len(l3) {
			return nil, false
		}
		return l3[start:], true
	case protoUDP:
		if len(l3) < off+8 {
			return nil, false
		}
		return l3[off+8:], true
	}
	return nil, false
}

// sniOf extracts the server_name from a TLS ClientHello record, or "".
// Bounds-checked at every step: this parses attacker-controlled bytes.
func sniOf(p []byte) string {
	if len(p) < 43 || p[0] != 0x16 || p[5] != 0x01 {
		return "" // not a handshake record carrying a ClientHello
	}
	i := 43 // record(5) + handshake(4) + version(2) + random(32)
	if i >= len(p) {
		return ""
	}
	i += 1 + int(p[i]) // session id
	if i+2 > len(p) {
		return ""
	}
	i += 2 + int(p[i])<<8 + int(p[i+1]) // cipher suites
	if i+1 > len(p) {
		return ""
	}
	i += 1 + int(p[i]) // compression methods
	if i+2 > len(p) {
		return ""
	}
	i += 2 // extensions length
	for i+4 <= len(p) {
		etype := int(p[i])<<8 | int(p[i+1])
		elen := int(p[i+2])<<8 | int(p[i+3])
		i += 4
		if i+elen > len(p) {
			return ""
		}
		if etype == 0 && elen >= 5 { // server_name
			nlen := int(p[i+3])<<8 | int(p[i+4])
			if i+5+nlen <= len(p) {
				return string(p[i+5 : i+5+nlen])
			}
			return ""
		}
		i += elen
	}
	return ""
}

// httpHostOf extracts a Host header from a plain-text HTTP request, or "".
func httpHostOf(p []byte) string {
	if len(p) < 16 || len(p) > 8192 {
		return ""
	}
	s := string(p)
	if !strings.HasPrefix(s, "GET ") && !strings.HasPrefix(s, "POST ") &&
		!strings.HasPrefix(s, "HEAD ") && !strings.HasPrefix(s, "PUT ") {
		return ""
	}
	for _, line := range strings.Split(s, "\r\n") {
		if len(line) > 5 && strings.EqualFold(line[:5], "host:") {
			h := strings.TrimSpace(line[5:])
			if i := strings.IndexByte(h, ':'); i >= 0 {
				h = h[:i]
			}
			return h
		}
	}
	return ""
}
