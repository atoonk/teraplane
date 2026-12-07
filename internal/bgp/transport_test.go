package bgp

import (
	"context"
	"net/netip"
	"testing"
	"time"

	api "github.com/osrg/gobgp/v3/api"
	gobgpsrv "github.com/osrg/gobgp/v3/pkg/server"

	"github.com/atoonk/teraplane/internal/hoststack"
)

// TestGoBGPListensOnHostStack proves a GoBGP speaker binds and accepts BGP (TCP
// :179) on a dataplane IP served by the userspace host stack — the whole point.
// It starts a BgpServer whose transport is the host stack, then dials 10.0.0.1:179
// through that same stack (loopback via HandleLocal) and confirms the TCP
// connection is accepted by GoBGP's listener.
func TestGoBGPListensOnHostStack(t *testing.T) {
	stk, err := hoststack.New([]netip.Prefix{netip.MustParsePrefix("10.0.0.1/24")}, 1500, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer stk.Close()
	UseHostStack(stk)

	s := gobgpsrv.NewBgpServer()
	go s.Serve()
	defer s.Stop()

	ctx := context.Background()
	if err := s.StartBgp(ctx, &api.StartBgpRequest{Global: &api.Global{
		Asn:             65001,
		RouterId:        "10.0.0.1",
		ListenPort:      179,
		ListenAddresses: []string{"10.0.0.1"},
	}}); err != nil {
		t.Fatalf("StartBgp on host stack: %v", err)
	}
	// give the listener goroutine a moment to bind
	time.Sleep(200 * time.Millisecond)

	dctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	conn, err := stk.DialContextTCP(dctx, netip.MustParseAddrPort("10.0.0.1:179"))
	if err != nil {
		t.Fatalf("dial GoBGP :179 over the host stack: %v", err)
	}
	conn.Close()
	t.Log("GoBGP accepted a BGP TCP connection on the host-stack dataplane IP 10.0.0.1:179")
}

// TestHostDialLocalAddress locks the source-address contract of the dial hook:
// an IPv6 local address in GoBGP's host:port form must bind the SYN's source
// (the review found "[fd7a::1]:0" was silently unparseable, so IPv6 BGP over a
// tunnel fell back to an arbitrary source the peer drops), ":0" must fall
// through to stack-chosen, and garbage must be an error rather than a silent
// wrong-source session.
func TestHostDialLocalAddress(t *testing.T) {
	out := make(chan []byte, 16)
	s, err := hoststack.New([]netip.Prefix{
		netip.MustParsePrefix("192.0.2.1/24"),
		netip.MustParsePrefix("fd7a:115c:a1e0::1/48"),
	}, 1500, false, func(p []byte, _ hoststack.GSOInfo) {
		select {
		case out <- append([]byte(nil), p...):
		default:
		}
	})
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	UseHostStack(s)

	dialSYN := func(laddr, raddr string) []byte {
		t.Helper()
		for len(out) > 0 {
			<-out
		}
		ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
		defer cancel()
		go gobgpsrv.HostDial(ctx, laddr, raddr) // remote never answers; we only need the SYN
		select {
		case p := <-out:
			return p
		case <-time.After(time.Second):
			t.Fatalf("no SYN left the stack for laddr=%q raddr=%q", laddr, raddr)
			return nil
		}
	}

	// IPv6 source in host:port form: the SYN must carry it.
	p := dialSYN("[fd7a:115c:a1e0::1]:0", "[fd7a:115c:a1e0::2]:179")
	if p[0]>>4 != 6 {
		t.Fatalf("not IPv6: % x", p[:1])
	}
	if src := netip.AddrFrom16([16]byte(p[8:24])); src != netip.MustParseAddr("fd7a:115c:a1e0::1") {
		t.Fatalf("SYN source %v, want the configured local address", src)
	}

	// Unset source (":0"): stack chooses; a SYN must still go out.
	p = dialSYN(":0", "192.0.2.9:179")
	if p[0]>>4 != 4 {
		t.Fatalf("not IPv4: % x", p[:1])
	}

	// Garbage source: a hard error, never a silent wrong-source dial.
	if _, err := gobgpsrv.HostDial(context.Background(), "nonsense:0", "192.0.2.9:179"); err == nil {
		t.Fatal("bad local address must be an error")
	}
}
