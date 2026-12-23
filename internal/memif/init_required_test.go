package memif

// The master's handshake as a peer on the socket sees it. INIT is where the
// peer names the interface id and the mode and presents the secret, so a
// connection that reaches CONNECT without one has been checked for nothing.
// These tests speak the wire format to a real master and assert three things
// for every wrong order: what the master answers, that the port never comes
// up, and that a correct peer connecting afterwards passes packets both ways.
//
// They do not call the ordering predicate: they would still fail if the
// handshake loop stopped consulting it.

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/atoonk/teraplane/internal/dataplane"
	"github.com/atoonk/teraplane/internal/robustness"
)

const (
	initTestID     uint32 = 7
	initTestSecret        = "s3cret"
)

// sockDir is a directory for a master's socket, removed when the test ends.
//
// A unix socket path holds 107 bytes. t.TempDir carries the test's and the
// subtest's names, and it and os.MkdirTemp("", ...) both sit under TMPDIR,
// which a build runner may set to something long. So the directory is made in
// /tmp by name, where the path has a fixed, short length whatever the
// environment says.
func sockDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "mi")
	if err != nil {
		t.Fatalf("temp dir: %v", err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	return dir
}

func openInitMaster(t *testing.T, secret string, queues int) *Port {
	t.Helper()
	sock := filepath.Join(sockDir(t), "m.sock")
	p, err := Open(Config{Name: "memif-init", Socket: sock, ID: initTestID,
		Mode: ModeEthernet, Secret: secret, Queues: queues})
	if err != nil {
		t.Fatalf("open master: %v", err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

// rawSlave is a peer that sends whatever it is told to, in any order. shm is
// a real Peer's shared memory, so the regions and rings it offers are valid:
// when the master refuses a message, the order is the only thing wrong with it.
type rawSlave struct {
	t    *testing.T
	mc   *msgConn
	shm  *Peer
	gone bool
}

// close releases the socket and the shared memory, once: Peer.Close closes
// its descriptors by number each time it is called, and a second call could
// close one this process has reused since.
func (s *rawSlave) close() {
	if !s.gone {
		s.gone = true
		s.shm.Close()
	}
}

// reply is what came back for one message: a control message, or the error
// that says the connection is gone.
type reply struct {
	step   string
	typ    MsgType
	reason string
	err    error
}

func (r reply) String() string {
	switch {
	case r.err != nil:
		return fmt.Sprintf("%s -> (%v)", r.step, r.err)
	case r.typ == MsgDisconnect:
		return fmt.Sprintf("%s -> disconnect %q", r.step, r.reason)
	}
	return fmt.Sprintf("%s -> %v", r.step, r.typ)
}

// closed reports that the connection is gone: end of stream on a receive, or
// a send or receive the kernel refused because the master closed its end.
// Nothing else is that. A receive timeout is a master that neither answered
// nor hung up, and a short reply is a master that answered wrongly.
func (r reply) closed() bool {
	return errors.Is(r.err, io.EOF) || errors.Is(r.err, unix.EPIPE) || errors.Is(r.err, unix.ECONNRESET)
}

// dialRaw connects and consumes the HELLO. Every receive is bounded, the wait
// for HELLO included, so a master that accepts and then says nothing, or stops
// answering part way, fails the test instead of hanging it. It is closed when
// the test ends; a test that needs it gone sooner calls close, which is safe
// to call again.
func dialRaw(t *testing.T, sock string) *rawSlave {
	t.Helper()
	fd, err := dialSeqpacket(sock)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	mc := &msgConn{fd: fd}
	if err := mc.setReadTimeout(10 * time.Second); err != nil {
		mc.close()
		t.Fatal(err)
	}
	buf, hfd, err := mc.recv()
	if hfd >= 0 {
		unix.Close(hfd)
	}
	if err != nil || msgType(buf) != MsgHello {
		mc.close()
		t.Fatalf("expected hello, got %v (%v)", msgType(buf), err)
	}
	shm := &Peer{mc: mc, ringSize: 1 << 8, bufSize: int(DefaultBufferLen), q: make([]peerRing, 1)}
	if err := shm.allocRegion(8); err != nil {
		shm.Close()
		t.Fatalf("alloc region: %v", err)
	}
	s := &rawSlave{t: t, mc: mc, shm: shm}
	t.Cleanup(s.close)
	return s
}

func (s *rawSlave) exchange(step string, msg []byte, fd int) reply {
	r := reply{step: step}
	if r.err = s.mc.send(msg, fd); r.err != nil {
		return r
	}
	buf, rfd, err := s.mc.recv()
	if rfd >= 0 {
		unix.Close(rfd)
	}
	if err != nil {
		r.err = err
		return r
	}
	if len(buf) < MsgSize {
		r.err = fmt.Errorf("short reply of %d bytes", len(buf))
		return r
	}
	r.typ = msgTypeOf(buf)
	if r.typ == MsgDisconnect {
		r.reason = decodeDisconnect(buf).Reason
	}
	return r
}

func initMsg(id uint32, mode Mode, secret string) []byte {
	in := &Init{Version: Version, ID: id, Mode: mode}
	copy(in.Secret[:], secret)
	copy(in.Name[:], "raw-slave")
	return in.encode()
}

// do sends the named messages in order and returns every reply. It does not
// stop at a refusal: what the master does with the messages that follow one
// is part of what is under test.
func (s *rawSlave) do(secret string, steps ...string) []reply {
	s.t.Helper()
	q := &s.shm.q[0]
	var name [IfNameSize]byte
	copy(name[:], "raw-slave")
	var out []reply
	for _, step := range steps {
		var msg []byte
		fd := -1
		switch step {
		case "init":
			msg = initMsg(initTestID, ModeEthernet, secret)
		case "init-wrong-secret":
			msg = initMsg(initTestID, ModeEthernet, "not-"+secret)
		case "init-no-secret":
			msg = initMsg(initTestID, ModeEthernet, "")
		case "init-wrong-id":
			msg = initMsg(initTestID+1, ModeEthernet, secret)
		case "init-wrong-mode":
			msg = initMsg(initTestID, ModeIP, secret)
		case "init-wrong-version":
			in := &Init{Version: 0x0100, ID: initTestID, Mode: ModeEthernet}
			copy(in.Secret[:], secret)
			msg = in.encode()
		case "add-region":
			msg, fd = (&AddRegion{Index: 0, Size: uint64(len(s.shm.region))}).encode(), s.shm.regionFd
		case "add-ring-s2m":
			msg = (&AddRing{S2M: true, Region: 0, Offset: uint32(q.s2m.base), Log2RingSize: 8}).encode()
			fd = q.s2mIntFd
		case "add-ring-m2s":
			msg = (&AddRing{S2M: false, Region: 0, Offset: uint32(q.m2s.base), Log2RingSize: 8}).encode()
			fd = q.m2sIntFd
		case "connect":
			msg = encodeConnect(MsgConnect, name)
		case "disconnect":
			msg = (&Disconnect{Reason: "changed my mind"}).encode()
		case "hello":
			msg = (&Hello{MinVersion: Version, MaxVersion: Version}).encode()
		case "ack":
			msg = encodeAck()
		case "connected":
			msg = encodeConnect(MsgConnected, name)
		case "none":
			msg = make([]byte, MsgSize)
		case "unknown":
			msg = make([]byte, MsgSize)
			le.PutUint16(msg[0:2], 0x7fff)
		default:
			s.t.Fatalf("unknown step %q", step)
		}
		out = append(out, s.exchange(step, msg, fd))
	}
	return out
}

func describe(rs []reply) string {
	parts := make([]string, len(rs))
	for i, r := range rs {
		parts[i] = r.String()
	}
	return strings.Join(parts, "; ")
}

// What the master's disconnect says for each kind of refusal: the part of the
// real text that no other refusal shares. "INIT" alone would match the name of
// the message type, and "id" would match "invalid".
const (
	reasonOrder   = "expected one INIT before setup"
	reasonSecret  = "secret mismatch"
	reasonID      = "does not match configured"
	reasonMode    = "mismatch (want"
	reasonVersion = "unsupported memif version"
)

// setup is the rest of a handshake after INIT.
var setup = []string{"add-region", "add-ring-s2m", "add-ring-m2s", "connect"}

// assertNeverUp: the port is down once the master has answered a refused
// handshake, at the generation it had before. That is a reading at one
// instant; what rules out a connection published at any moment, this one or
// later, is freshPeerWorks, which requires the next real connection to be
// exactly one generation on from genBefore.
func assertNeverUp(t *testing.T, p *Port, genBefore uint64) {
	t.Helper()
	if p.Connected() {
		t.Error("the port is connected after a handshake that must be refused")
	}
	if up, gen := p.LinkState(); up || gen != genBefore {
		t.Errorf("link up=%v generation %d, want down and still %d: a refused "+
			"handshake published a connection", up, gen, genBefore)
	}
	if n := p.Panics(); n != 0 {
		t.Errorf("the master recovered %d panic(s) refusing a handshake", n)
	}
}

// passBothWays sends one frame from the peer to the master and one back, and
// compares the bytes.
func passBothWays(t *testing.T, dp *dataplane.Dataplane, p *Port, pr *Peer) {
	t.Helper()
	fr := v4Frame([6]byte{2, 0, 0, 0, 0, 1}, [6]byte{2, 0, 0, 0, 0, 9}, 0x0a000001, 0x0a000002, 64)
	if err := pr.Inject(fr); err != nil {
		t.Fatalf("inject: %v", err)
	}
	f := dp.GetFrame()
	if n := p.Read(dp, f, 16); n != 1 {
		t.Fatalf("the master read %d frames from the peer, want 1", n)
	}
	if got := dp.Pool.Bytes(f.Buffers[0], dp.Pool.Meta(f.Buffers[0])); !bytes.Equal(got, fr) {
		t.Fatalf("peer to master: got %x want %x", got, fr)
	}
	p.Write(dp, f)
	got := pr.RecvAll(1, 5*time.Second)
	if len(got) != 1 || !bytes.Equal(got[0], fr) {
		t.Fatalf("master to peer: the peer received %d frames, want the one sent", len(got))
	}
}

// freshPeerWorks is the second half of every refusal test: the refused
// connection left nothing behind that stops the right peer from connecting.
// genBefore is the link generation read before the refused connection was
// opened. The generation counts every connection the master published, so
// reading exactly genBefore+1 here says this connection is the only one since:
// the refused handshake brought the link up at no point, however briefly.
func freshPeerWorks(t *testing.T, p *Port, secret string, genBefore uint64) {
	t.Helper()
	pr, err := Connect(PeerConfig{Socket: p.Socket(), ID: initTestID, Mode: ModeEthernet,
		Log2RingSize: 8, Secret: secret})
	if err != nil {
		t.Fatalf("a correct peer could not connect after the refusal: %v", err)
	}
	// Once: Peer.Close closes its descriptors by number on every call.
	closePeer := sync.OnceFunc(func() { pr.Close() })
	t.Cleanup(closePeer)
	// The link, not Connected: the master publishes the connection and then
	// raises the link, and the generation is read from the link.
	if gen := waitLink(t, p, true); gen != genBefore+1 {
		t.Fatalf("link generation %d after a correct handshake, want %d", gen, genBefore+1)
	}
	passBothWays(t, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1}), p, pr)
	closePeer()
	waitDisconnected(t, p)
}

func masterName(secret string) string {
	if secret == "" {
		return "master without a secret"
	}
	return "master with a secret"
}

// TestHandshakeRefusesSetupWithoutInit: every order of messages that reaches
// for shared memory, rings or CONNECT without exactly one accepted INIT in
// front of it. Before the check existed the first row connected: add-region,
// both rings and connect were each acknowledged and the port came up, on a
// master with a secret the peer never sent.
func TestHandshakeRefusesSetupWithoutInit(t *testing.T) {
	type tc struct {
		name  string
		steps []string
		// refusedAt is the index of the step answered with a disconnect;
		// every step before it is acknowledged and every step after it finds
		// the connection closed.
		refusedAt int
		reason    string // text the disconnect must contain, case and all
		needs     string // "secret": only meaningful on a master that has one
	}
	cases := []tc{
		{name: "add-region first", steps: setup, reason: reasonOrder},
		{name: "add-ring first", steps: []string{"add-ring-s2m", "add-ring-m2s", "connect"}, reason: reasonOrder},
		{name: "connect first", steps: []string{"connect"}, reason: reasonOrder},
		{name: "init twice", steps: append([]string{"init", "init"}, setup...), refusedAt: 1, reason: reasonOrder},
		{name: "init again after setup", steps: []string{"init", "add-region", "add-ring-s2m", "add-ring-m2s", "init", "connect"},
			refusedAt: 4, reason: reasonOrder},
		{name: "wrong secret then setup", steps: append([]string{"init-wrong-secret"}, setup...), reason: reasonSecret, needs: "secret"},
		{name: "no secret then setup", steps: append([]string{"init-no-secret"}, setup...), reason: reasonSecret, needs: "secret"},
		{name: "wrong id then setup", steps: append([]string{"init-wrong-id"}, setup...), reason: reasonID},
		{name: "wrong mode then setup", steps: append([]string{"init-wrong-mode"}, setup...), reason: reasonMode},
		{name: "wrong version then setup", steps: append([]string{"init-wrong-version"}, setup...), reason: reasonVersion},
		// A refused INIT ends the connection. A correct INIT sent after it
		// on the same socket is not a second chance: it belongs on a new one.
		{name: "wrong secret then correct init", steps: append([]string{"init-wrong-secret", "init"}, setup...), reason: reasonSecret, needs: "secret"},
		{name: "wrong id then correct init", steps: append([]string{"init-wrong-id", "init"}, setup...), reason: reasonID},
		// Messages only a master sends, and ones nobody sends.
		{name: "hello first", steps: append([]string{"hello"}, setup...), reason: reasonOrder},
		{name: "ack first", steps: append([]string{"ack"}, setup...), reason: reasonOrder},
		{name: "connected first", steps: []string{"connected"}, reason: reasonOrder},
		{name: "none first", steps: append([]string{"none"}, setup...), reason: reasonOrder},
		{name: "unknown type first", steps: append([]string{"unknown"}, setup...), reason: reasonOrder},
		{name: "hello after init", steps: append([]string{"init", "hello"}, setup...), refusedAt: 1, reason: "unexpected hello during handshake"},
		{name: "ack after init", steps: append([]string{"init", "ack"}, setup...), refusedAt: 1, reason: "unexpected ack during handshake"},
		{name: "connected after init", steps: []string{"init", "connected"}, refusedAt: 1, reason: "unexpected connected during handshake"},
		{name: "none after init", steps: append([]string{"init", "none"}, setup...), refusedAt: 1, reason: "unexpected none during handshake"},
		{name: "unknown type after init", steps: append([]string{"init", "unknown"}, setup...), refusedAt: 1, reason: "unexpected msg(32767) during handshake"},
	}
	for _, secret := range []string{initTestSecret, ""} {
		master := masterName(secret)
		for _, c := range cases {
			if c.needs == "secret" && secret == "" {
				continue
			}
			t.Run(master+"/"+c.name, func(t *testing.T) {
				p := openInitMaster(t, secret, 0)
				_, gen := p.LinkState()
				s := dialRaw(t, p.Socket())
				rs := s.do(secret, c.steps...)
				t.Logf("exchange: %s", describe(rs))

				for i, r := range rs {
					if r.err == nil && r.typ == MsgConnected {
						t.Fatalf("the master CONNECTED a peer after %q: %s",
							strings.Join(c.steps[:i+1], ", "), describe(rs))
					}
					switch {
					case i < c.refusedAt:
						if r.err != nil || r.typ != MsgAck {
							t.Fatalf("step %d (%s) should have been acknowledged: %s", i, r.step, describe(rs))
						}
					case i == c.refusedAt:
						if r.err != nil || r.typ != MsgDisconnect {
							t.Fatalf("step %d (%s) should have been answered with a disconnect: %s", i, r.step, describe(rs))
						}
						if !strings.Contains(r.reason, c.reason) {
							t.Errorf("the disconnect for %s says %q, which does not contain %q",
								r.step, r.reason, c.reason)
						}
					default:
						if !r.closed() {
							t.Fatalf("step %d (%s) was answered after the refusal; the "+
								"connection should be closed: %s", i, r.step, describe(rs))
						}
					}
				}
				assertNeverUp(t, p, gen)
				freshPeerWorks(t, p, secret, gen)
			})
		}
	}
}

// TestHandshakeDisconnectBeforeInit: a peer may leave before it has said who
// it is. The master answers with a disconnect of its own, closes, and waits
// for the next peer.
func TestHandshakeDisconnectBeforeInit(t *testing.T) {
	for _, secret := range []string{initTestSecret, ""} {
		t.Run(masterName(secret), func(t *testing.T) {
			p := openInitMaster(t, secret, 0)
			_, gen := p.LinkState()
			s := dialRaw(t, p.Socket())
			rs := s.do(secret, "disconnect", "init", "add-region")
			s.close()
			t.Logf("exchange: %s", describe(rs))
			if rs[0].err != nil || rs[0].typ != MsgDisconnect || !strings.Contains(rs[0].reason, "changed my mind") {
				t.Fatalf("want the master's own disconnect carrying the peer's reason, got %s", rs[0])
			}
			if !rs[1].closed() || !rs[2].closed() {
				t.Fatalf("the connection stayed open after the peer disconnected: %s", describe(rs))
			}
			assertNeverUp(t, p, gen)
			freshPeerWorks(t, p, secret, gen)
		})
	}
}

// TestHandshakeInOrderConnects: the order every real peer uses, sent by hand,
// on a master with a secret and on one without. INIT is required on both.
func TestHandshakeInOrderConnects(t *testing.T) {
	for _, secret := range []string{initTestSecret, ""} {
		t.Run(masterName(secret), func(t *testing.T) {
			p := openInitMaster(t, secret, 0)
			s := dialRaw(t, p.Socket())
			rs := s.do(secret, append([]string{"init"}, setup...)...)
			t.Logf("exchange: %s", describe(rs))
			for i, r := range rs[:len(rs)-1] {
				if r.err != nil || r.typ != MsgAck {
					t.Fatalf("step %d (%s) was not acknowledged: %s", i, r.step, describe(rs))
				}
			}
			if last := rs[len(rs)-1]; last.err != nil || last.typ != MsgConnected {
				t.Fatalf("connect was not answered with connected: %s", describe(rs))
			}
			if gen := waitLink(t, p, true); gen != 1 {
				t.Fatalf("link generation %d after the first connection, want 1", gen)
			}
			passBothWays(t, dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1}), p, s.shm)
			s.close()
			waitDisconnected(t, p)
			// And the same through Connect, the peer everything else uses.
			freshPeerWorks(t, p, secret, 1)
		})
	}
}

// passQueues sends one frame on each of the peer's rings, reads them on the
// master's queues, sends each back on the queue that read it and then one more
// from the last queue, and counts what the peer receives.
func passQueues(t *testing.T, p *Port, pr *Peer, queues int) {
	t.Helper()
	for i := 0; i < pr.Queues(); i++ {
		fr := tagged(i)
		if pr.TxBurst(1, func(_ int, b []byte) int { return copy(b, fr) }) != 1 {
			t.Fatalf("TxBurst on ring %d sent nothing", i)
		}
	}
	read := 0
	var last *dataplane.Dataplane
	for q := 0; q < queues; q++ {
		dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
		dp.SetWorkerID(q)
		last = dp
		f := dp.GetFrame()
		n := p.Queue(q).Read(dp, f, 16)
		want := 0
		if q < pr.Queues() {
			want = 1
		}
		if n != want {
			t.Fatalf("queue %d read %d frames, want %d", q, n, want)
		}
		read += n
		if n > 0 {
			p.Queue(q).Write(dp, f)
		}
	}
	f := last.GetFrame()
	id, ok := last.Pool.Alloc()
	if !ok {
		t.Fatal("pool alloc")
	}
	fr := tagged(queues - 1)
	copy(last.Pool.Data(id)[dataplane.Headroom:], fr)
	last.Pool.Meta(id).Reset(dataplane.Headroom, uint16(len(fr)), 0)
	f.Buffers[0], f.N = id, 1
	p.Queue(queues-1).Write(last, f)
	if got := pr.RecvAll(read+1, 5*time.Second); len(got) != read+1 {
		t.Fatalf("the peer received %d frames, want %d", len(got), read+1)
	}
	if d := p.TxDrops(); d != 0 {
		t.Fatalf("TxDrops = %d, want 0", d)
	}
}

// TestHandshakeMultiQueueAfterRefusal: the controls. A multi-queue master
// refuses a peer that skips INIT like any other, and afterwards still takes a
// peer that opens a ring pair per queue, and one that opens fewer rings than
// the master has queues.
func TestHandshakeMultiQueueAfterRefusal(t *testing.T) {
	const queues = 4
	for _, rings := range []int{queues, 2, 1} {
		t.Run(fmt.Sprintf("%d rings on %d queues", rings, queues), func(t *testing.T) {
			p := openInitMaster(t, initTestSecret, queues)
			_, gen := p.LinkState()
			s := dialRaw(t, p.Socket())
			rs := s.do(initTestSecret, setup...)
			if rs[0].err != nil || rs[0].typ != MsgDisconnect {
				t.Fatalf("add-region with no INIT was not refused: %s", describe(rs))
			}
			assertNeverUp(t, p, gen)

			pr, err := Connect(PeerConfig{Socket: p.Socket(), ID: initTestID, Mode: ModeEthernet,
				Log2RingSize: 8, Secret: initTestSecret, Queues: rings})
			if err != nil {
				t.Fatalf("connect after the refusal: %v", err)
			}
			defer pr.Close()
			if got := waitLink(t, p, true); got != gen+1 {
				t.Fatalf("link generation %d after the correct handshake, want %d: "+
					"the refused one published a connection", got, gen+1)
			}
			if pr.Queues() != rings {
				t.Fatalf("the peer opened %d ring pairs, want %d", pr.Queues(), rings)
			}
			c := p.conn.Load()
			if len(c.rxRings) != rings || len(c.txRings) != rings || c.txShared != (rings < queues) {
				t.Fatalf("conn has %d rx and %d tx rings, shared %v; want %d, %d, %v",
					len(c.rxRings), len(c.txRings), c.txShared, rings, rings, rings < queues)
			}
			passQueues(t, p, pr, queues)
		})
	}
}

// TestHandshakeRefusalChurn: 200 rounds of a refused handshake followed by a
// real connection and a disconnect. Nothing may accumulate: no goroutine, no
// descriptor, and no connection the master published for a refused peer.
func TestHandshakeRefusalChurn(t *testing.T) {
	const rounds = 200
	p := openInitMaster(t, initTestSecret, 0)
	dp := dataplane.NewForwarder(dataplane.Config{Routes: -1, Outputs: 1})
	refusals := [][]string{
		setup,
		append([]string{"init", "init"}, setup...),
		append([]string{"init-wrong-secret", "init"}, setup...),
		{"connect"},
		{"disconnect"},
		{"init", "add-region", "add-ring-s2m", "init"},
	}
	round := func(i int) {
		s := dialRaw(t, p.Socket())
		rs := s.do(initTestSecret, refusals[i%len(refusals)]...)
		s.close()
		for _, r := range rs {
			if r.err == nil && r.typ == MsgConnected {
				t.Fatalf("round %d: the master connected a peer it must refuse: %s", i, describe(rs))
			}
		}
		if last := rs[len(rs)-1]; !last.closed() && last.typ != MsgDisconnect {
			t.Fatalf("round %d: the handshake was not refused: %s", i, describe(rs))
		}

		pr, err := Connect(PeerConfig{Socket: p.Socket(), ID: initTestID, Mode: ModeEthernet,
			Log2RingSize: 8, Secret: initTestSecret})
		if err != nil {
			t.Fatalf("round %d: connect after the refusal: %v", i, err)
		}
		waitConnected(t, p)
		passBothWays(t, dp, p, pr)
		pr.Close()
		waitDisconnected(t, p)
	}
	// One round of each kind first, so first-use allocations are not counted.
	for i := range refusals {
		round(i)
	}
	_, genBase := p.LinkState()
	base := robustness.Take()
	for i := 0; i < rounds; i++ {
		round(i)
	}
	d := robustness.Take().Since(base)
	t.Logf("%d rounds: %s", rounds, d)
	if d.Leaked(2, 2) {
		t.Fatalf("%d refuse/connect/disconnect rounds leaked: %s", rounds, d)
	}
	if _, gen := p.LinkState(); gen != genBase+rounds {
		t.Errorf("link generation advanced by %d over %d rounds: a refused "+
			"handshake brought the link up", gen-genBase, rounds)
	}
	if n := p.Panics(); n != 0 {
		t.Errorf("the master recovered %d panic(s)", n)
	}
	if dp.Pool.NumFree() != dp.Pool.Cap() {
		t.Errorf("buffer leak: %d free of %d", dp.Pool.NumFree(), dp.Pool.Cap())
	}
}
