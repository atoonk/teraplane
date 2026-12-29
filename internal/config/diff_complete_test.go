package config

import (
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// The differ decides what a commit does. A statement it cannot see commits
// with "No changes.", is written to the config file, and takes effect at the
// next restart: a named policer's rate was one (the old bucket kept metering),
// `system hostname` another (the NAT log went on carrying the old name).
//
// TestDiffSeesEveryPrintedStatement is the structural guard. It takes every
// config it can find, and for every line the printer writes it makes mutants:
// the line deleted, each statement of a one-line block deleted, the last
// number bumped, on/off flipped. A mutant that still parses, validates and
// prints differently is a different configuration, and Diff must say so in
// both directions.

const diffCorpus = `
system { hostname edge; worker-idle poll; session-limits { lb-dnat 500000; endpoint-policy 200000; } }
acl {
    filter scrub {
        term dns  { protocol udp; destination-port 53; action rate-limit dns-caps; }
        term http { protocol tcp; destination-port 443; action rate-limit 200m; }
        term icmp { protocol icmp; count pings; action permit; }
        default-action permit;
    }
}
policers {
    dns-caps { rate-limit 100m; rate-limit 20000 pps; burst 32k; }
    spare { rate-limit 10k pps; }
}
interfaces {
    wan0 { driver afpacket; mtu 1600; tcp-mss 1452; address 203.0.113.1/30; ingress-acl [ scrub ];
        vlan 10 { address 10.10.0.1/24; mtu 1500; tcp-mss mtu; }
        vlan 11 { address 10.11.0.1/24; mtu 1600;
            vrrp 11 { address 10.11.0.254; version 2; advertise-interval 3; }
        }
        service-vlan 11 {
            vlan 7 { address 10.11.7.1/24; mtu 1500; tcp-mss 1400; }
        }
    }
    lan0 { driver afpacket; address 10.0.0.1/24; address 2001:db8::1/64;
        vrrp 7 { address 10.0.0.254; address 2001:db8::fe; address fe80::7;
            priority 110; advertise-interval 0.5; preempt off; accept off; }
        vrrp 8 { address 10.0.0.253; version 3; checksum pseudo-header; }
    }
    up0 { driver afpacket; }
    up1 { driver afpacket; }
    bond0 { address 198.51.100.1/24;
        bond { member up0; member up1; min-links 2; lacp passive; lacp-rate slow; lacp-system-priority 100; }
    }
}
routing {
    table main {
        route 0.0.0.0/0 { next-hop 203.0.113.2; }
        route 192.0.2.0/24 { discard; }
    }
}
`

func TestDiffSeesEveryPrintedStatement(t *testing.T) {
	corpus := map[string]string{"embedded": diffCorpus}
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
	missed := map[string]string{}
	var parsed, mutants, live int
	for name, src := range corpus {
		c, err := Parse(name, src)
		if err != nil || Validate(c) != nil {
			if name == "embedded" {
				t.Fatalf("the embedded corpus does not validate: %v %v", err, Validate(c))
			}
			continue
		}
		parsed++
		text := Print(c)
		lines := strings.Split(text, "\n")
		try := func(mut []string, what string) {
			mutants++
			m, err := Parse("mutant", strings.Join(mut, "\n"))
			if err != nil || Validate(m) != nil || Print(m) == text {
				return
			}
			live++
			for dir, d := range map[string][]Change{"delete": Diff(c, m), "add": Diff(m, c)} {
				if len(d) == 0 {
					missed[shapeOf(what)+" ("+dir+")"] = what + "   [" + filepath.Base(name) + "]"
				}
			}
		}
		splice := func(i int, repl ...string) []string {
			return append(append(append([]string{}, lines[:i]...), repl...), lines[i+1:]...)
		}
		for i, l := range lines {
			tl := strings.TrimSpace(l)
			if tl == "}" || (!strings.HasSuffix(tl, ";") && !strings.HasSuffix(tl, "}")) {
				continue
			}
			ctx := blockPath(lines, i)
			if !inheritedVLANMTU(lines, i) {
				try(splice(i), ctx+" :: "+tl)
			}
			f := strings.Fields(l)
			for k := len(f) - 1; k >= 1; k-- {
				w := strings.TrimSuffix(f[k], ";")
				nw := ""
				if n, err := strconv.Atoi(w); err == nil {
					nw = strconv.Itoa(n + 1)
				} else if w == "on" {
					nw = "off"
				} else if w == "off" {
					nw = "on"
				} else if n, err := strconv.Atoi(strings.TrimRight(w, "kms")); err == nil && len(w) > 1 {
					nw = strconv.Itoa(n+1) + w[len(strconv.Itoa(n)):]
				}
				if nw == "" {
					continue
				}
				g := append([]string{}, f...)
				g[k] = strings.Replace(f[k], w, nw, 1)
				try(splice(i, strings.Join(g, " ")), ctx+" :: "+tl+"  =>  "+nw)
			}
			if o := strings.Index(tl, "{"); o >= 0 && strings.HasSuffix(tl, "}") {
				inner := strings.Split(strings.TrimSpace(tl[o+1:len(tl)-1]), ";")
				for k, st := range inner {
					if strings.TrimSpace(st) == "" {
						continue
					}
					rest := append(append([]string{}, inner[:k]...), inner[k+1:]...)
					try(splice(i, tl[:o+1]+strings.Join(rest, ";")+" }"),
						ctx+" :: "+strings.TrimSpace(tl[:o])+" { "+strings.TrimSpace(st)+" }")
				}
			}
		}
	}
	t.Logf("%d configs, %d mutants, %d of them valid and different", parsed, mutants, live)
	if live < 40 {
		t.Fatalf("only %d live mutants: the test is not exercising the differ", live)
	}
	keys := make([]string, 0, len(missed))
	for k := range missed {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		t.Errorf("an empty diff for the %s", strings.Replace(k[strings.LastIndex(k, "(")+1:], ")", "", 1)+" of: "+missed[k])
	}
}

// A VLAN's MTU defaults to its parent's, and the differ compares the effective
// value: deleting a VLAN `mtu` equal to the parent's is not a change. That one
// mutant is skipped; every other MTU mutant (the bump, a VLAN MTU that differs
// from its parent's) still has to be seen.
func inheritedVLANMTU(lines []string, i int) bool {
	tl := strings.TrimSpace(lines[i])
	if !strings.HasPrefix(tl, "mtu ") {
		return false
	}
	ind := func(s string) int { return len(s) - len(strings.TrimLeft(s, " ")) }
	j := i - 1
	for ; j >= 0 && ind(lines[j]) >= ind(lines[i]); j-- {
	}
	if j < 0 || !strings.HasPrefix(strings.TrimSpace(lines[j]), "vlan ") {
		return false
	}
	vi := ind(lines[j])
	for j--; j >= 0 && ind(lines[j]) >= vi; j-- {
		if ind(lines[j]) == vi && strings.TrimSpace(lines[j]) == tl {
			return true // the parent interface says the same
		}
	}
	return false
}

// shapeOf reduces a statement to its keywords so one report stands for a class.
func shapeOf(s string) string {
	f := strings.Fields(s)
	for i, w := range f {
		if strings.ContainsAny(w, "0123456789") {
			f[i] = "N"
		}
	}
	return strings.Join(f, " ")
}

func blockPath(lines []string, i int) string {
	ind := len(lines[i]) - len(strings.TrimLeft(lines[i], " "))
	var ctx []string
	for j := i - 1; j >= 0 && ind > 0; j-- {
		l := lines[j]
		li := len(l) - len(strings.TrimLeft(l, " "))
		if li < ind && strings.HasSuffix(strings.TrimSpace(l), "{") {
			ctx = append([]string{strings.Fields(l)[0]}, ctx...)
			ind = li
		}
	}
	return strings.Join(ctx, " > ")
}

// TestDiffPolicerAndHostname pins the two the mutation test found, with the
// properties the engine relies on: a policer edit is a live ACL change (the
// program is re-pushed, no port restart), a hostname change is its own line.
func TestDiffPolicerAndHostname(t *testing.T) {
	base := mustParse(t, diffCorpus)
	pol := mustParse(t, strings.Replace(diffCorpus, "rate-limit 20000 pps", "rate-limit 30000 pps", 1))
	d := Diff(base, pol)
	if len(d) != 1 || d[0].Kind != KindACL || d[0].Verb != Modify || d[0].PortRestart {
		t.Fatalf("a policer rate edit: %+v, want one live acl modify", d)
	}
	gone := mustParse(t, strings.Replace(diffCorpus, "spare { rate-limit 10k pps; }", "", 1))
	if d := Diff(base, gone); len(d) != 1 || d[0].Kind != KindACL || d[0].PortRestart {
		t.Fatalf("an unused policer deleted: %+v, want one live acl modify", d)
	}
	host := mustParse(t, strings.Replace(diffCorpus, "hostname edge", "hostname core", 1))
	d = Diff(base, host)
	if len(d) != 1 || d[0].Kind != KindSystem || d[0].Old != "edge" || d[0].New != "core" || d[0].PortRestart {
		t.Fatalf("a hostname change: %+v, want one system change edge -> core", d)
	}
	if rank(KindSystem) == 99 {
		t.Fatal("KindSystem has no rank")
	}
	if len(Diff(base, mustParse(t, diffCorpus))) != 0 {
		t.Fatal("the same config twice is a change")
	}
}
