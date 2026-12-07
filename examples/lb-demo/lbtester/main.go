// lbtester drives an HTTP VIP and reports which backend ("origin") answered
// each request, so a demo can show the load balancer's distribution and how
// little it reshuffles when the backend set changes (docs how-to: load
// balancing with Teraplane).
//
// Each request is sent from a FIXED client source port (base+i). A fixed
// 5-tuple is what the balancer hashes and what its per-worker flow cache pins,
// so re-running with the same base port after a backend add/remove lets the
// caller compare, port by port, how many flows moved. SO_REUSEADDR/REUSEPORT
// plus net.ipv4.tcp_tw_reuse=1 in the client netns let a port be reused across
// rounds without waiting out TIME_WAIT.
//
// The body each origin serves is its own name (e.g. "origin-3"); the tester
// prints a histogram and, with -out, writes a {sourcePort: origin} JSON map for
// an external compare step.
package main

import (
	"bufio"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"sort"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const soReusePort = 15 // SO_REUSEPORT (not in the syscall package on all versions)

func main() {
	vip := flag.String("vip", "198.51.100.100", "VIP address")
	port := flag.Int("port", 80, "VIP TCP port")
	n := flag.Int("n", 200, "number of requests (one per source port)")
	base := flag.Int("base", 20000, "first client source port")
	label := flag.String("label", "", "label for the histogram header")
	out := flag.String("out", "", "write a {sourcePort: origin} JSON map here")
	flag.Parse()

	target := net.JoinHostPort(*vip, strconv.Itoa(*port))
	byPort := make(map[string]string, *n)
	hist := map[string]int{}
	var fails int
	for i := 0; i < *n; i++ {
		sp := *base + i
		origin, err := fetch(target, sp)
		if err != nil {
			fails++
			continue
		}
		byPort[strconv.Itoa(sp)] = origin
		hist[origin]++
	}

	if *label != "" {
		fmt.Printf("== %s ==\n", *label)
	}
	origins := make([]string, 0, len(hist))
	for o := range hist {
		origins = append(origins, o)
	}
	sort.Strings(origins)
	total := *n - fails
	for _, o := range origins {
		c := hist[o]
		pct := 0.0
		if total > 0 {
			pct = 100 * float64(c) / float64(total)
		}
		fmt.Printf("  %-12s %4d  %5.1f%%  %s\n", o, c, pct, bar(pct))
	}
	fmt.Printf("  %-12s %4d requests, %d backends, %d failed\n", "total:", total, len(hist), fails)

	if *out != "" {
		b, _ := json.MarshalIndent(byPort, "", "  ")
		if err := os.WriteFile(*out, b, 0o644); err != nil {
			fmt.Fprintln(os.Stderr, "write out:", err)
			os.Exit(1)
		}
	}
}

// fetch opens one HTTP/1.0 connection from the given client source port and
// returns the trimmed response body (the origin's name).
func fetch(target string, srcPort int) (string, error) {
	d := net.Dialer{
		Timeout:   3 * time.Second,
		LocalAddr: &net.TCPAddr{Port: srcPort},
		Control: func(_, _ string, c syscall.RawConn) error {
			return c.Control(func(fd uintptr) {
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1)
				syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, soReusePort, 1)
			})
		},
	}
	conn, err := d.Dial("tcp", target)
	if err != nil {
		return "", err
	}
	defer conn.Close()
	conn.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := conn.Write([]byte("GET / HTTP/1.0\r\nHost: vip\r\n\r\n")); err != nil {
		return "", err
	}
	r := bufio.NewReader(conn)
	// skip headers up to the blank line, then read the body
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return "", err
		}
		if strings.TrimRight(line, "\r\n") == "" {
			break
		}
	}
	body, _ := r.ReadString('\n')
	body = strings.TrimSpace(body)
	if body == "" {
		return "", fmt.Errorf("empty body")
	}
	return body, nil
}

func bar(pct float64) string {
	return strings.Repeat("#", int(pct/2.5+0.5))
}
