// pcpc is a small Port Control Protocol (RFC 6887) client for the e2e labs
// and for poking a Teraplane CGNAT by hand. It sends one request and prints
// the reply as key=value lines, so a lab tests the exit code first and the
// fields second.
//
//	pcpc -server 100.64.0.1 -op map -proto udp -iport 5000 -lifetime 600
//	pcpc -server 100.64.0.1 -op peer -proto tcp -iport 443 -peer 203.0.113.9:8443
//	pcpc -server 100.64.0.1 -op announce
//	pcpc -server 100.64.0.1 -raw 0200000000000000...
//
// Exit codes: 0 a reply arrived and decoded (the RFC result is printed, even
// an error result), 2 no reply within the timeout, 3 the reply did not
// decode, 1 bad arguments.
package main

import (
	"crypto/rand"
	"encoding/hex"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/atoonk/teraplane/internal/pcp"
)

func main() {
	server := flag.String("server", "", "PCP server address (the subscriber's gateway)")
	port := flag.Int("port", pcp.Port, "PCP server UDP port")
	op := flag.String("op", "map", "opcode: map, peer or announce")
	proto := flag.String("proto", "udp", "protocol: tcp, udp, or a number")
	iport := flag.Int("iport", 0, "internal port to expose")
	eport := flag.Int("eport", 0, "suggested external port (0 lets the server choose)")
	eaddr := flag.String("eaddr", "", "suggested external address (empty lets the server choose)")
	lifetime := flag.Uint("lifetime", 3600, "requested lifetime in seconds (0 deletes)")
	nonce := flag.String("nonce", "", "24 hex digits; random when empty (printed so a refresh can reuse it)")
	client := flag.String("client", "", "PCP Client IP address field (defaults to the socket's source address)")
	preferFailure := flag.Bool("prefer-failure", false, "add the PREFER_FAILURE option")
	thirdParty := flag.String("third-party", "", "add a THIRD_PARTY option naming this internal address")
	peer := flag.String("peer", "", "PEER only: remote peer as ip:port")
	version := flag.Int("version", pcp.Version, "protocol version byte")
	rawHex := flag.String("raw", "", "send these hex bytes verbatim instead of building a request")
	timeout := flag.Duration("timeout", 2*time.Second, "how long to wait for a reply")
	count := flag.Int("count", 1, "send the request this many times (rate-limit probes); the last reply is printed")
	flag.Parse()

	if *server == "" {
		fatal(1, "-server is required")
	}
	srv, err := netip.ParseAddr(*server)
	if err != nil {
		fatal(1, "-server: %v", err)
	}
	conn, err := net.DialUDP("udp", nil, net.UDPAddrFromAddrPort(netip.AddrPortFrom(srv, uint16(*port))))
	if err != nil {
		fatal(1, "dial: %v", err)
	}
	defer conn.Close()

	var wire []byte
	if *rawHex != "" {
		wire, err = hex.DecodeString(strings.ReplaceAll(*rawHex, " ", ""))
		if err != nil {
			fatal(1, "-raw: %v", err)
		}
	} else {
		req := pcp.Request{Version: uint8(*version), Lifetime: uint32(*lifetime)}
		local := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
		req.ClientIP = local
		if *client != "" {
			if req.ClientIP, err = netip.ParseAddr(*client); err != nil {
				fatal(1, "-client: %v", err)
			}
		}
		switch *op {
		case "announce":
			req.Opcode = pcp.OpAnnounce
		case "map", "peer":
			req.Opcode = pcp.OpMap
			if *op == "peer" {
				req.Opcode = pcp.OpPeer
				ap, err := netip.ParseAddrPort(*peer)
				if err != nil {
					fatal(1, "-peer: %v", err)
				}
				req.RemoteIP, req.RemotePort = ap.Addr(), ap.Port()
			}
			req.Protocol = protoNumber(*proto)
			req.InternalPort = uint16(*iport)
			req.SuggestedPort = uint16(*eport)
			if *eaddr != "" {
				if req.SuggestedIP, err = netip.ParseAddr(*eaddr); err != nil {
					fatal(1, "-eaddr: %v", err)
				}
			}
			if *nonce == "" {
				if _, err := rand.Read(req.Nonce[:]); err != nil {
					fatal(1, "nonce: %v", err)
				}
			} else {
				b, err := hex.DecodeString(*nonce)
				if err != nil || len(b) != len(req.Nonce) {
					fatal(1, "-nonce: want 24 hex digits")
				}
				copy(req.Nonce[:], b)
			}
			if *thirdParty != "" {
				a, err := netip.ParseAddr(*thirdParty)
				if err != nil {
					fatal(1, "-third-party: %v", err)
				}
				req.Options = append(req.Options, pcp.Option{Code: pcp.OptThirdParty, Data: addr16(a)})
			}
			if *preferFailure {
				req.Options = append(req.Options, pcp.Option{Code: pcp.OptPreferFailure})
			}
			fmt.Printf("nonce=%s\n", hex.EncodeToString(req.Nonce[:]))
		default:
			fatal(1, "-op: map, peer or announce")
		}
		wire = pcp.EncodeRequest(&req)
	}

	var reply []byte
	buf := make([]byte, pcp.MaxMessage+64)
	for i := 0; i < *count; i++ {
		if _, err := conn.Write(wire); err != nil {
			fatal(2, "send: %v", err)
		}
		_ = conn.SetReadDeadline(time.Now().Add(*timeout))
		n, err := conn.Read(buf)
		if err != nil {
			reply = nil
			continue
		}
		reply = append(reply[:0], buf[:n]...)
	}
	if reply == nil {
		fmt.Println("result=TIMEOUT")
		os.Exit(2)
	}
	resp, req, err := pcp.DecodeResponse(reply)
	if err != nil {
		fmt.Printf("result=UNDECODABLE bytes=%s\n", hex.EncodeToString(reply))
		os.Exit(3)
	}
	fmt.Printf("opcode=%s\n", strings.ToLower(pcp.OpcodeName(req.Opcode)))
	fmt.Printf("result=%s\n", pcp.ResultName(resp.Result))
	fmt.Printf("code=%d\n", resp.Result)
	fmt.Printf("lifetime=%d\n", resp.Lifetime)
	fmt.Printf("epoch=%d\n", resp.Epoch)
	if req.Opcode == pcp.OpMap || req.Opcode == pcp.OpPeer {
		if resp.ExternalIP.IsValid() {
			fmt.Printf("ext=%s\n", netip.AddrPortFrom(resp.ExternalIP, resp.ExternalPort))
		}
		fmt.Printf("extport=%d\n", resp.ExternalPort)
	}
	for _, o := range resp.Options {
		fmt.Printf("option=%d\n", o.Code)
	}
}

func protoNumber(s string) uint8 {
	switch strings.ToLower(s) {
	case "tcp":
		return 6
	case "udp":
		return 17
	case "icmp":
		return 1
	}
	var n int
	if _, err := fmt.Sscanf(s, "%d", &n); err != nil || n < 0 || n > 255 {
		fatal(1, "-proto: tcp, udp or a number")
	}
	return uint8(n)
}

func addr16(a netip.Addr) []byte {
	if a.Is4() {
		a = netip.AddrFrom16(a.As16())
	}
	b := a.As16()
	return b[:]
}

func fatal(code int, format string, args ...any) {
	fmt.Fprintf(os.Stderr, "pcpc: "+format+"\n", args...)
	os.Exit(code)
}
