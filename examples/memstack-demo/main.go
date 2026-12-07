// memstack-demo: HTTP over the memif fast tier, no kernel networking anywhere
// in the path. Two roles:
//
//	serve  - an HTTP server listening on a memstack address
//	get    - an HTTP client fetching a URL through a memstack attachment
//
// Wire both through a Teraplane daemon with two memif master interfaces and the
// request travels app -> netstack -> memif -> routed graph -> memif -> netstack
// -> app, with ARP resolved for real on both sides.
//
//	memstack-demo serve -socket /run/m1.sock -addr 10.244.1.2/24 -gw 10.244.1.1 -port 8080
//	memstack-demo get   -socket /run/m0.sock -addr 10.244.0.2/24 -gw 10.244.0.1 \
//	    -url http://10.244.1.2:8080/hello
package main

import (
	"context"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"os"
	"time"

	"github.com/atoonk/teraplane/internal/memstack"
)

func attach(fs *flag.FlagSet, args []string) (*memstack.Net, *flag.FlagSet, error) {
	socket := fs.String("socket", "", "memif master socket path")
	id := fs.Uint("id", 0, "memif interface id")
	addrS := fs.String("addr", "", "this app's address, e.g. 10.244.0.2/24")
	gwS := fs.String("gw", "", "default gateway (the daemon's interface address)")
	if err := fs.Parse(args); err != nil {
		return nil, nil, err
	}
	addr, err := netip.ParsePrefix(*addrS)
	if err != nil {
		return nil, nil, fmt.Errorf("-addr: %w", err)
	}
	gw, err := netip.ParseAddr(*gwS)
	if err != nil {
		return nil, nil, fmt.Errorf("-gw: %w", err)
	}
	n, err := memstack.Attach(memstack.Config{
		Socket: *socket, ID: uint32(*id), Addr: addr, Gateway: gw,
	})
	if err != nil {
		return nil, nil, err
	}
	fmt.Fprintf(os.Stderr, "attached %s via %s (gw %s)\n", addr, *socket, gw)
	return n, fs, nil
}

func serve(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	port := fs.Uint("port", 8080, "TCP port to listen on")
	n, _, err := attach(fs, args)
	if err != nil {
		return err
	}
	defer n.Close()
	l, err := n.ListenTCP(uint16(*port))
	if err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "http server on :%d (over memif)\n", *port)
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "hello from the memif fast tier: %s %s\n", r.Method, r.URL.Path)
	})
	// /bulk streams zeros for throughput measurement: get -url .../bulk -bulk N
	mux.HandleFunc("/bulk", func(w http.ResponseWriter, r *http.Request) {
		n := int64(1 << 30)
		if v := r.URL.Query().Get("n"); v != "" {
			fmt.Sscanf(v, "%d", &n)
		}
		w.Header().Set("Content-Length", fmt.Sprint(n))
		buf := make([]byte, 256<<10)
		for n > 0 {
			c := int64(len(buf))
			if c > n {
				c = n
			}
			if _, err := w.Write(buf[:c]); err != nil {
				return
			}
			n -= c
		}
	})
	return http.Serve(l, mux)
}

func get(args []string) error {
	fs := flag.NewFlagSet("get", flag.ExitOnError)
	url := fs.String("url", "", "URL to fetch (host must be reachable through the daemon)")
	n, _, err := attach(fs, args)
	if err != nil {
		return err
	}
	defer n.Close()
	client := &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
				ap, err := netip.ParseAddrPort(addr)
				if err != nil {
					return nil, err
				}
				return n.DialContextTCP(ctx, ap)
			},
		},
	}
	t0 := time.Now()
	resp, err := client.Get(*url)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	// print up to 4KB of body (the demo/e2e case), then count the rest without
	// buffering it (the bulk case).
	head, err := io.ReadAll(io.LimitReader(resp.Body, 4<<10))
	if err != nil {
		return err
	}
	rest, err := io.Copy(io.Discard, resp.Body)
	if err != nil {
		return err
	}
	el := time.Since(t0)
	nbytes := int64(len(head)) + rest
	fmt.Printf("HTTP %s  %d bytes in %v  (%.2f Gbit/s)\n",
		resp.Status, nbytes, el.Round(time.Millisecond),
		float64(nbytes)*8/el.Seconds()/1e9)
	if nbytes <= 4<<10 {
		fmt.Printf("%s", head)
	}
	return nil
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: memstack-demo serve|get [flags]")
		os.Exit(2)
	}
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(os.Args[2:])
	case "get":
		err = get(os.Args[2:])
	default:
		err = fmt.Errorf("unknown role %q (serve|get)", os.Args[1])
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}
