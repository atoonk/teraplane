package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A commit writes the running config to the config file, and the daemon boots
// from that file. The printer writes nearly every name and value bare, so a
// name the lexer accepted in quotes (`table "a b" { }`, `hostname "p 7";`)
// committed, forwarded, and left a file that fails with "expected: table
// <name> { ... }" at the next start: a router that does not come back from a
// reboot. The few values the printer did quote went through %q, which escapes
// what the lexer never unescapes, so a backslash doubled on every write.
//
// TestAcceptedConfigIsWritable is the structural guard: whatever the parser
// and validation accept, the printer must write in a form that reads back as
// the same configuration. It takes every config it can find and replaces each
// word of each printed line with hostile quoted values.

const writebackCorpus = `
system {
    hostname edge;
    metrics { listen 127.0.0.1; port 9100; }
    dpdk { log-level "pmd.net.mlx5:debug"; eal-args [ "--iova-mode=va" "-a" ]; }
}
interfaces {
    wan0 { driver afpacket; address 203.0.113.1/30; service-vlan 100 { vlan 20 { address 192.0.2.1/24; } } service-vlan 300 { protocol 802.1q; vlan 10 { address 192.0.4.1/24; } } }
    lan0 { driver afpacket; address 10.0.0.1/24; }
    d0 { driver dpdk; dpdk { device "0000:c1:00.1"; devargs "rxq_cqe_comp_en=0"; } address 10.5.0.1/24; }
    wg0 {
        driver wireguard;
        wireguard {
            private-key EXAMPLEKEYREPLACEWITHOUTPUTOFWGGENKEYAAAAAA=;
            listen-port 51820;
            listen-address 203.0.113.1;
            peer a { public-key hJ0XcZ7c8mX8pY6u1M9nQ3hW2rT5vB7kL0sD4fG6jHc=; endpoint "203.0.113.2:51820"; allowed-ips [ 10.9.0.2/32 ]; }
        }
        address 10.9.0.1/30;
    }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 203.0.113.2; }
    }
    table red { }
    bmp { listen "127.0.0.1:11019"; }
    bgp {
        local-as 65001;
        router-id 203.0.113.1;
        filter in { deny as-path "_6500[0-9]_"; permit 0.0.0.0/0 orlonger; }
        neighbor 203.0.113.2 { peer-as 65002; import in; }
    }
}
`

var hostileWords = []string{`"x y"`, `""`, `"{"`, `"a;b"`, `"a#b"`, `"a\d"`, `"[x]"`, `"inactive:"`}

func TestAcceptedConfigIsWritable(t *testing.T) {
	corpus := map[string]string{"embedded": writebackCorpus, "diff": diffCorpus}
	for _, root := range []string{"../../examples", os.Getenv("DIFF_CORPUS")} {
		if root == "" {
			continue
		}
		filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
			if err == nil && !d.IsDir() && strings.HasSuffix(p, ".conf") {
				if b, err := os.ReadFile(p); err == nil {
					corpus[p] = string(b)
				}
			}
			return nil
		})
	}
	bad := map[string]string{}
	var parsed, mutants, live int
	shapes := map[string]bool{} // one mutant per (statement shape, word, payload), not per line
	for name, src := range corpus {
		c, err := Parse(name, src)
		if err == nil {
			err = Validate(c)
		}
		if err != nil {
			if name == "embedded" {
				t.Fatalf("the embedded corpus does not validate: %v", err)
			}
			continue
		}
		parsed++
		text, err := Writable(c)
		if err != nil {
			t.Errorf("%s: a config from the corpus is not writable: %v", name, err)
			continue
		}
		lines := strings.Split(text, "\n")
		for i, l := range lines {
			f := strings.Fields(l)
			ctx := blockPath(lines, i)
			for k, w := range f {
				if strings.ContainsAny(w, "{}[]") || w == ";" {
					continue
				}
				semi := ""
				if strings.HasSuffix(w, ";") {
					semi = ";"
				}
				for _, h := range hostileWords {
					key := shapeOf(ctx+" :: "+strings.TrimSpace(l)) + "|" + f[0] + "|" + string(rune('0'+k)) + "|" + h
					if shapes[key] {
						continue
					}
					shapes[key] = true
					g := append([]string{}, f...)
					g[k] = h + semi
					mut := append(append(append([]string{}, lines[:i]...), strings.Join(g, " ")), lines[i+1:]...)
					mutants++
					m, err := Parse("mutant", strings.Join(mut, "\n"))
					if err != nil || Validate(m) != nil {
						continue
					}
					live++
					if _, err := Writable(m); err != nil {
						bad[shapeOf(ctx)+" :: "+f[0]+" word "+string(rune('0'+k))+" = "+h] = err.Error() + "   [" + filepath.Base(name) + "]"
					}
				}
			}
		}
	}
	t.Logf("%d configs, %d mutants, %d of them accepted", parsed, mutants, live)
	if live == 0 {
		t.Fatal("no mutant was accepted: the test exercises nothing")
	}
	for k, v := range bad {
		t.Errorf("accepted, but the file it writes does not read back: %s\n      %s", k, v)
	}
}

// TestQuotedWords pins the lexer's side: what a quoted word may hold, where.
func TestQuotedWords(t *testing.T) {
	base := "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\n"
	refused := map[string]string{
		`system { hostname "p 7"; }`:                                   "single word",
		`routing { table "a b" { } }`:                                  "single word",
		`routing { table "{" { } }`:                                    "single word",
		`system { hostname ""; }`:                                      "empty name",
		`acl { filter "f;g" { default-action permit; } }`:              "single word",
		`policers { "p#1" { rate-limit 10 pps; } }`:                    "single word",
		`interfaces { b { driver afpacket; ingress-acl [ "x y" ]; } }`: "single word",
	}
	for src, want := range refused {
		_, err := Parse("t", base+src)
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: got %v, want an error containing %q", src, err, want)
		}
	}
	// Quoting a plain word is harmless and is written back bare.
	c, err := Parse("t", base+`system { hostname "edge"; }`)
	if err != nil || c.System.Hostname != "edge" {
		t.Fatalf("a quoted plain word: %v", err)
	}
	// Where the printer quotes, the value survives verbatim, write after write.
	src := base + `routing { bgp { local-as 65001; router-id 10.0.0.1;
	    filter in { deny as-path "^65001(_[0-9]+)*\d{2} [x]$"; permit 0.0.0.0/0 orlonger; } } }`
	c, err = Parse("t", src)
	if err != nil {
		t.Fatal(err)
	}
	const re = `^65001(_[0-9]+)*\d{2} [x]$`
	for i := 0; i < 3; i++ {
		var got string
		for _, f := range c.Routing.BGP.Filters {
			for _, r := range f.Rules {
				if r.AsPath != "" {
					got = r.AsPath
				}
			}
		}
		if got != re {
			t.Fatalf("after %d writes the as-path is %q, want %q", i, got, re)
		}
		if c, err = Parse("t", Print(c)); err != nil {
			t.Fatalf("write %d does not read back: %v", i+1, err)
		}
	}
}

// TestWritableCatchesWhatTheLexerNeverSaw: `set` words and API calls build
// the model without the lexer.
func TestWritableCatchesWhatTheLexerNeverSaw(t *testing.T) {
	c, err := Parse("t", "interfaces { a { driver afpacket; address 10.0.0.1/24; } }\n")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Writable(c); err != nil {
		t.Fatalf("a plain config: %v", err)
	}
	for _, line := range []string{"set system hostname a;b", "set system hostname a#b", `set system hostname a"b`, "set system hostname {"} {
		m := c.Clone()
		if err := ApplySet(m, line); err != nil {
			continue // refused outright is as good
		}
		if _, err := Writable(m); err == nil {
			t.Errorf("%q: accepted, and Writable passes a file that reads back as:\n%s", line, Print(m))
		}
	}
}
