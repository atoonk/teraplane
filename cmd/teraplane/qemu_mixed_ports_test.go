//go:build qemu_integration

// Three real guests on three routed vhost-user ports that one worker serves.
// Guest A sends to B and C by turns, so that the port changes with nearly every
// packet, and each of them has to get what was sent to it in order, unchanged,
// and also while the other one is restarted. A second test has a memif beside
// the guests on the same worker.
//
//	TERAPLANE_QEMU_TEST=1 go test -tags qemu_integration -run TestQEMUMixed -timeout 15m -v ./cmd/teraplane/

package main

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/atoonk/teraplane/internal/engine"
	"github.com/atoonk/teraplane/internal/memif"
	"github.com/atoonk/teraplane/internal/vhostuser"
)

// mixGuest is what the guests run. A datagram is a number for the test, its
// place in its flow, and a part of a pattern that depends on that place.
const mixGuest = `
import hashlib, json, os, random, select, socket, struct, sys, threading, time
pat = bytes((i * i * 7 + (i >> 5) + i * 31) & 255 for i in range(8192))
def body(seq): return pat[seq & 4095:(seq & 4095) + 2 + seq * 37 % 1300]
def out(name, v):
    with open('/tmp/' + name + '.part', 'w') as f: json.dump(v, f)
    os.rename('/tmp/' + name + '.part', '/tmp/' + name)
def fam(a): return socket.AF_INET6 if ':' in a else socket.AF_INET

def usend(name, pps, run, *dst):
    # to each address by turns, and then as often in a random order
    socks = []
    for a in dst:
        s = socket.socket(fam(a), socket.SOCK_DGRAM)
        s.setsockopt(socket.SOL_SOCKET, 32, 1 << 24)    # SO_SNDBUFFORCE
        s.connect((a, 7000)); socks.append(s)
    n, turn, errs = [0] * len(dst), list(range(len(dst))), 0
    order = turn * 8
    for i in range(8): order += random.sample(turn, len(turn))
    pps, run, sent, t0 = int(pps), int(run), 0, time.monotonic()
    while not os.path.exists('/tmp/stop'):
        for i in order:
            seq = n[i]
            try: socks[i].send(struct.pack('>II', run, seq) + body(seq))
            except OSError: errs += 1    # unreachable while the other guest is away
            n[i] = seq + 1
        sent += len(order)
        late = t0 + sent / pps - time.monotonic()
        if late > 0: time.sleep(late)
        elif late < -.02: t0 -= late    # this guest did not run: no burst to make up for it
    out(name, {'sent': dict(zip(dst, n)), 'errors': errs})

def urecv(name, run):
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, 33, 1 << 26)    # SO_RCVBUFFORCE
    s.bind(('::', 7000)); s.settimeout(.2)
    f, run, hdr = {}, int(run), struct.Struct('>II')
    out(name + '.ready', 1)
    while True:
        try: d, a = s.recvfrom(65536)
        except socket.timeout:
            if os.path.exists('/tmp/done'): break
            continue
        r, seq = hdr.unpack_from(d)
        if r != run: continue
        k = 'v4' if '.' in a[0] else 'v6'
        c = f.get(k)
        now = time.monotonic()
        if c is None: c = f[k] = {'got': 0, 'first': seq, 'next': seq, 'missing': 0, 'old': 0, 'bad': 0, 'gap': 0., 'at': now}
        if d[8:] != body(seq): c['bad'] += 1
        c['gap'] = max(c['gap'], now - c['at']); c['at'] = now
        c['got'] += 1
        if seq >= c['next']:
            c['missing'] += seq - c['next']; c['next'] = seq + 1
        else: c['old'] += 1
    s2 = [l.split() for l in open('/proc/net/snmp') if l.startswith('Udp:')]
    out(name, {'flows': f, 'rcvbuf_errors': int(dict(zip(*s2))['RcvbufErrors'])})

def tserve(name):
    s = socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(('::', 7001)); s.listen(64)
    def one(c):
        h, buf = hashlib.sha256(), bytearray(1 << 18)
        while True:
            n = c.recv_into(buf)
            if not n: break
            h.update(memoryview(buf)[:n])
        c.sendall(h.digest()); c.close()
    out(name + '.ready', 1)
    while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()

def tsend(name, mb, *dst):
    # writes of many sizes with no delay: super-frames and small segments mixed
    big, res = pat * 200, {}
    def one(i, a):
        c = socket.socket(fam(a)); c.settimeout(60)
        c.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1); c.connect((a, 7001))
        h, left, r, t0 = hashlib.sha256(), int(mb) << 20, random.Random(i), time.monotonic()
        while left:
            n = min(left, r.choice((1, 100, 700, 1448, 3000, 20000, 65536, 200000)))
            o = r.randrange(8192); b = memoryview(big)[o:o + n]
            c.sendall(b); h.update(b); left -= n
        c.shutdown(socket.SHUT_WR); d = b''
        while len(d) < 32:
            x = c.recv(32 - len(d))
            if not x: break
            d += x
        res['%d %s' % (i, a)] = {'same': d == h.digest(), 'gbps': (int(mb) << 23) / 1e9 * 1.048576 / (time.monotonic() - t0) }
    def safe(i, a):
        try: one(i, a)
        except Exception as e: res['%d %s' % (i, a)] = {'same': False, 'error': repr(e)}
    ts = [threading.Thread(target=safe, args=x) for x in enumerate(dst)]
    [t.start() for t in ts]; [t.join() for t in ts]
    out(name, res)
globals()[sys.argv[1]](*sys.argv[2:])
`

func (v *vm) install(t *testing.T) {
	t.Helper()
	v.mustSSH(t, "echo "+base64.StdEncoding.EncodeToString([]byte(mixGuest))+" | base64 -d >/root/mix.py; rm -f /tmp/stop /tmp/done")
}

// start runs a part of mixGuest in the background.
func (v *vm) start(t *testing.T, part, name string, args ...string) {
	t.Helper()
	v.mustSSH(t, fmt.Sprintf("rm -f /tmp/%[2]s /tmp/%[2]s.ready; setsid python3 /root/mix.py %[1]s %[2]s %[3]s </dev/null >/tmp/%[2]s.log 2>&1 &",
		part, name, strings.Join(args, " ")))
}

// reach waits until the way to each address is resolved, so that no packet of
// the test is dropped for that.
func (v *vm) reach(t *testing.T, addrs ...string) {
	t.Helper()
	for _, a := range addrs {
		v.mustSSH(t, "ping -c3 -i0.3 -W2 "+a)
	}
}

// result waits for a file that a part of mixGuest leaves behind.
func (v *vm) result(t *testing.T, name string, into any) {
	t.Helper()
	for end := time.Now().Add(3 * time.Minute); time.Now().Before(end); time.Sleep(300 * time.Millisecond) {
		if out, err := v.ssh("test ! -s /tmp/" + strings.TrimSuffix(name, ".ready") + ".log && cat /tmp/" + name); err == nil {
			if err := json.Unmarshal([]byte(out), into); err != nil {
				t.Fatalf("%s: %s: %v: %s", v.name, name, err, out)
			}
			return
		}
	}
	log, _ := v.ssh("cat /tmp/" + strings.TrimSuffix(name, ".ready") + ".log")
	t.Fatalf("%s: no %s: %s", v.name, name, log)
}

func (v *vm) ready(t *testing.T, name string) {
	t.Helper()
	var one int
	v.result(t, name+".ready", &one)
}

// mixTCP are the counters that show segments which were lost or changed places.
var mixTCP = []string{"TcpRetransSegs", "TcpExtTCPOFOQueue", "TcpExtTCPSACKReorder", "TcpExtTCPDSACKRecv", "TcpInErrs", "TcpInCsumErrors", "UdpInErrors"}

func (v *vm) nstat(t *testing.T) map[string]int {
	t.Helper()
	m := map[string]int{}
	for _, l := range strings.Split(v.mustSSH(t, "nstat -asz"), "\n") {
		var name string
		var n int
		if c, _ := fmt.Sscan(l, &name, &n); c == 2 {
			m[name] = n
		}
	}
	return m
}

type mixReceived struct {
	Flows map[string]struct {
		Got, First, Next, Missing, Old, Bad int
		Gap                                 float64
	}
	Rcvbuf int `json:"rcvbuf_errors"`
}

type mixSent struct {
	Sent   map[string]int
	Errors int
}

// mixFull is how many packets found the ring of a guest full so far: the host
// did not run it in time. Any other packet has to arrive.
func mixFull(eng *engine.Engine, n int) int {
	drops, _ := eng.Runner().TxDrops()
	return int(drops[eng.Runner().Ports[fmt.Sprintf("vm%d", n)]])
}

// checkUDP is for a guest that was there all the time, or since the packet
// that it saw first. full is what its ring did not take.
func checkUDP(t *testing.T, who string, r mixReceived, sent mixSent, n int, whole bool, full int) {
	t.Helper()
	lost := 0
	if len(r.Flows) != 2 {
		t.Errorf("%s: has %d flows, not IPv4 and IPv6: %+v", who, len(r.Flows), r)
	}
	for k, f := range r.Flows {
		addr := fmt.Sprintf("10.50.%d.5", n)
		if k == "v6" {
			addr = fmt.Sprintf("fd00:%d::5", n)
		}
		missing := f.Missing + sent.Sent[addr] - f.Next
		if whole {
			missing += f.First
		}
		t.Logf("%s %s: %d of %d, missing %d (ring full for %d in all), not in order %d, wrong contents %d, longest gap %.0f ms, socket overflows %d",
			who, k, f.Got, sent.Sent[addr], missing, full, f.Old, f.Bad, f.Gap*1000, r.Rcvbuf)
		if f.Got == 0 || f.Old != 0 || f.Bad != 0 {
			t.Errorf("%s %s: %d packets, %d not in order, %d with other contents", who, k, f.Got, f.Old, f.Bad)
		}
		lost += missing
	}
	if lost > full+r.Rcvbuf {
		t.Errorf("%s: %d packets are missing, and the ring was full for %d", who, lost, full)
	}
}

// mixedGuests boots a router with n guests and, if asked, a memif beside them,
// with one worker for all.
//
// The networks are not in 10.0.2.0/24, which is the guests' management network.
func mixedGuests(t *testing.T, n int, withMemif bool) (eng *engine.Engine, vms []*vm, sock string) {
	t.Helper()
	env := requireQEMU(t)
	dir := t.TempDir()
	var ifs, neigh strings.Builder
	for i := 1; i <= n; i++ {
		v := &vm{env: env, name: fmt.Sprintf("mixed%d", i), sshPort: 5660 + i, queues: 1,
			mac: fmt.Sprintf("02:fe:00:00:ab:%02x", i), socket: filepath.Join(dir, fmt.Sprintf("vm%d.sock", i))}
		vms = append(vms, v)
		fmt.Fprintf(&ifs, "    vm%d { driver vhostuser; mac 02:fe:00:00:12:%02x; vhost-user { socket %s; } address 10.50.%d.1/24; address fd00:%d::1/64; }\n",
			i, i, v.socket, i, i)
	}
	if withMemif {
		sock = filepath.Join(dir, "m.sock")
		fmt.Fprintf(&ifs, "    mem9 { driver memif; mac 02:fe:00:00:12:09; memif { socket %s; id 0; } address 10.50.9.1/24; }\n", sock)
		neigh.WriteString("    neighbor 10.50.9.5 02:fe:00:00:ab:09;\n")
	}
	eng = bootMemifd(t, dir, "interfaces {\n"+ifs.String()+"}\nrouting {\n    table main { }\n"+neigh.String()+"}\n")
	if w := len(eng.Runner().Workers); w != 1 {
		t.Fatalf("%d workers, not one", w)
	}
	for _, v := range vms {
		startVM(t, dir, v)
	}
	for i := range vms {
		mixedUp(t, eng, vms, i)
	}
	return eng, vms, sock
}

// mixedUp waits for a guest that has been started and gives it its addresses.
func mixedUp(t *testing.T, eng *engine.Engine, vms []*vm, i int) {
	t.Helper()
	v, n := vms[i], i+1
	v.waitSSH(t, 3*time.Minute)
	waitVhost(t, eng, fmt.Sprintf("vm%d", n))
	v.configureDUT(t, v.dutDev(t), fmt.Sprintf("10.50.%d.5/24", n), fmt.Sprintf("fd00:%d::5/64", n),
		fmt.Sprintf("10.50.%d.1", n), fmt.Sprintf("fd00:%d::1", n), "10.50.0.0/16", "fd00::/16")
	v.mustSSH(t, fmt.Sprintf("ping -c3 -i0.3 -W2 10.50.%d.1 >/dev/null; ping -6 -c5 -i0.3 -W2 fd00:%d::1", n, n))
	v.install(t)
}

func TestQEMUMixedPorts(t *testing.T) {
	eng, vms, _ := mixedGuests(t, 3, false)
	a, b, c := vms[0], vms[1], vms[2]
	both := []string{"10.50.2.5", "10.50.3.5", "fd00:2::5", "fd00:3::5"}
	const pps = "40000"
	full := func() [4]int { return [4]int{0, 0, mixFull(eng, 2), mixFull(eng, 3)} }
	was := full()

	// UDP to both, and none of it changes places.
	a.reach(t, both...)
	b.start(t, "urecv", "u1", "1")
	c.start(t, "urecv", "u1", "1")
	b.ready(t, "u1")
	c.ready(t, "u1")
	a.start(t, "usend", "s1", append([]string{pps, "1"}, both...)...)
	time.Sleep(15 * time.Second)
	a.mustSSH(t, "touch /tmp/stop")
	var sent mixSent
	a.result(t, "s1", &sent)
	time.Sleep(time.Second)
	for i, v := range vms[1:] {
		v.mustSSH(t, "touch /tmp/done")
		var r mixReceived
		v.result(t, "u1", &r)
		checkUDP(t, "udp vm"+fmt.Sprint(i+2), r, sent, i+2, true, full()[i+2]-was[i+2])
	}

	// TCP to both at once and back, with segmentation offload on. The router
	// cuts the super-frames up, or takes them through whole.
	for _, v := range vms {
		v.start(t, "tserve", "serve")
		v.ready(t, "serve")
	}
	for _, whole := range []bool{false, true} {
		func() {
			defer vhostuser.SetGSOPassthrough(vhostuser.SetGSOPassthrough(whole))
			before := make([]map[string]int, len(vms))
			for i, v := range vms {
				before[i] = v.nstat(t)
			}
			a.start(t, "tsend", "t", append([]string{"150"}, both...)...)
			b.start(t, "tsend", "t", "40", "10.50.1.5", "fd00:3::5")
			c.start(t, "tsend", "t", "40", "fd00:1::5", "10.50.2.5")
			for i, v := range vms {
				var res map[string]struct {
					Same  bool
					Gbps  float64
					Error string
				}
				v.result(t, "t", &res)
				t.Logf("tcp whole=%v from vm%d: %+v", whole, i+1, res)
				for to, r := range res {
					if !r.Same {
						t.Errorf("tcp whole=%v vm%d to %s: %s, or other contents", whole, i+1, to, r.Error)
					}
				}
			}
			reordered := 0
			for i, v := range vms {
				after, line := v.nstat(t), ""
				for _, k := range mixTCP {
					line += fmt.Sprintf(" %s %d", k, after[k]-before[i][k])
				}
				t.Logf("tcp whole=%v vm%d:%s", whole, i+1, line)
				reordered += after["TcpExtTCPSACKReorder"] - before[i]["TcpExtTCPSACKReorder"]
				if after["TcpInErrs"] != before[i]["TcpInErrs"] {
					t.Errorf("tcp whole=%v vm%d: wrong checksums", whole, i+1)
				}
			}
			if reordered > 20 { // it was some 100 to 250 when super-frames overtook the segments before them
				t.Errorf("tcp whole=%v: the senders saw %d segments change places", whole, reordered)
			}
			for i := range vms {
				st, _ := eng.Runner().VhostGSOStats(fmt.Sprintf("vm%d", i+1))
				t.Logf("whole=%v vm%d: %+v", whole, i+1, st)
				if whole && st.PassObjects == 0 {
					t.Errorf("no super-frame went whole to vm%d", i+1)
				}
			}
		}()
	}

	// C is killed and booted again while A goes on. B gets all of it.
	was = full()
	b.mustSSH(t, "rm -f /tmp/done")
	a.mustSSH(t, "rm -f /tmp/stop")
	b.start(t, "urecv", "u2", "2")
	b.ready(t, "u2")
	a.start(t, "usend", "s2", append([]string{pps, "2"}, both...)...)
	time.Sleep(3 * time.Second)
	c.stop()
	time.Sleep(5 * time.Second)
	startVM(t, "", c)
	mixedUp(t, eng, vms, 2)
	c.start(t, "urecv", "u2", "2")
	c.ready(t, "u2")
	time.Sleep(10 * time.Second)
	a.mustSSH(t, "touch /tmp/stop")
	a.result(t, "s2", &sent)
	time.Sleep(time.Second)
	for i, v := range vms[1:] {
		v.mustSSH(t, "touch /tmp/done")
		var r mixReceived
		v.result(t, "u2", &r)
		checkUDP(t, "udp while vm3 restarts, vm"+fmt.Sprint(i+2), r, sent, i+2, i == 0, full()[i+2]-was[i+2])
	}
}

// TestQEMUMixedMemif: guests and a memif on one worker, and traffic from a
// guest and from the memif to both kinds.
func TestQEMUMixedMemif(t *testing.T) {
	eng, vms, sock := mixedGuests(t, 2, true)
	a, b := vms[0], vms[1]
	peer, err := memif.Connect(memif.PeerConfig{Socket: sock, Mode: memif.ModeEthernet})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { peer.Close() }()
	waitPeer(t, eng, "mem9")
	pat := make([]byte, 8192)
	for i := range pat {
		pat[i] = byte(i*i*7 + i>>5 + i*31)
	}
	body := func(seq int) []byte { return pat[seq&4095:][:2+seq*37%1300] }

	// The peer's side of guest A to B and to the memif.
	next, got, missing := -1, 0, 0
	drain := func() {
		peer.RxBurst(func(f []byte) {
			if len(f) < 50 || f[12] != 8 || f[23] != 17 || binary.BigEndian.Uint16(f[36:]) != 7000 {
				return
			}
			seq := int(binary.BigEndian.Uint32(f[46:]))
			if next >= 0 && seq < next {
				t.Errorf("memif: packet %d after %d", seq, next-1)
			} else if next >= 0 {
				missing += seq - next
			}
			if !bytes.Equal(f[50:14+int(binary.BigEndian.Uint16(f[16:]))], body(seq)) {
				t.Errorf("memif: packet %d has other contents", seq)
			}
			next = seq + 1
			got++
		})
	}
	drainFor := func(d time.Duration) {
		for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Microsecond) {
			drain()
		}
	}
	was := mixFull(eng, 2)
	a.reach(t, "10.50.2.5", "fd00:2::5")
	b.start(t, "urecv", "u1", "1")
	b.ready(t, "u1")
	a.start(t, "usend", "s1", "40000", "1", "10.50.2.5", "10.50.9.5", "fd00:2::5")
	drainFor(8 * time.Second)
	for n := 0; n < 3; n++ { // the memif's peer goes, B has to get everything
		t.Logf("memif: %d packets, %d missing", got, missing)
		if got == 0 || missing*200 > got {
			t.Errorf("memif: %d packets, %d missing", got, missing)
		}
		peer.Close()
		time.Sleep(2 * time.Second)
		if peer, err = memif.Connect(memif.PeerConfig{Socket: sock, Mode: memif.ModeEthernet}); err != nil {
			t.Fatal(err)
		}
		next, got, missing = -1, 0, 0
		drainFor(5 * time.Second)
	}
	a.mustSSH(t, "touch /tmp/stop")
	var sent mixSent
	a.result(t, "s1", &sent)
	time.Sleep(time.Second)
	b.mustSSH(t, "touch /tmp/done")
	var r mixReceived
	b.result(t, "u1", &r)
	checkUDP(t, "udp from vm1 to vm2 and memif, vm2", r, sent, 2, true, mixFull(eng, 2)-was)

	// The memif to both guests by turns, in bursts.
	for _, v := range vms {
		v.mustSSH(t, "rm -f /tmp/done")
		v.start(t, "urecv", "u3", "3")
		v.ready(t, "u3")
	}
	seq, before := [3]int{}, [3]int{0, mixFull(eng, 1), mixFull(eng, 2)}
	n := 0
	for end := time.Now().Add(10 * time.Second); time.Now().Before(end); time.Sleep(2 * time.Millisecond) {
		peer.TxBurst(64, func(_ int, buf []byte) int {
			n++
			dst := 1 + n%2
			pay := body(seq[dst])
			f := buf[:50+len(pay)]
			clear(f[:50])
			copy(f, []byte{2, 0xfe, 0, 0, 0x12, 9, 2, 0xfe, 0, 0, 0xab, 9, 8, 0, 0x45})
			binary.BigEndian.PutUint16(f[16:], uint16(len(f)-14))
			f[22], f[23] = 64, 17
			copy(f[26:], []byte{10, 50, 9, 5, 10, 50, byte(dst), 5})
			binary.BigEndian.PutUint16(f[24:], ^mixSum(f[14:34], 0))
			binary.BigEndian.PutUint16(f[34:], 7000)
			binary.BigEndian.PutUint16(f[36:], 7000)
			binary.BigEndian.PutUint16(f[38:], uint16(len(f)-34))
			binary.BigEndian.PutUint32(f[42:], 3)
			binary.BigEndian.PutUint32(f[46:], uint32(seq[dst]))
			copy(f[50:], pay)
			seq[dst]++
			return len(f)
		})
		drain()
	}
	time.Sleep(time.Second)
	for i, v := range vms {
		v.mustSSH(t, "touch /tmp/done")
		var r mixReceived
		v.result(t, "u3", &r)
		f := r.Flows["v4"]
		lost, full := seq[i+1]-f.Got, mixFull(eng, i+1)-before[i+1]
		t.Logf("memif to vm%d: %d of %d, not in order %d, wrong contents %d", i+1, f.Got, seq[i+1], f.Old, f.Bad)
		if f.Got == 0 || f.Old != 0 || f.Bad != 0 || lost > full {
			t.Errorf("memif to vm%d: %d of %d packets, ring full for %d, %d not in order, %d with other contents", i+1, f.Got, seq[i+1], full, f.Old, f.Bad)
		}
	}
}
