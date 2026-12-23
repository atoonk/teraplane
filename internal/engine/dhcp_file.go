package engine

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/atoonk/teraplane/internal/config"
	"github.com/atoonk/teraplane/internal/dhcp"
	"github.com/atoonk/teraplane/internal/runner"
)

// The DHCP leases the daemon keeps across its own restart: <state-dir>/
// dhcp-leases.json, written as the leases change and read once at start (main
// hands the records to the runner, which asks each client's server for the
// address it had: RFC 2131 3.2, INIT-REBOOT).
//
// One choice is isolated here: at a stop a lease is kept only if it is on
// disk, and given back (RELEASE) otherwise. dhcpKeepOnStop false gives every
// lease back at every stop, as before.

const (
	dhcpFileName = "dhcp-leases.json"
	// dhcpFileMax is the most that is read of the file: a lease is a few
	// hundred bytes, and a file of a megabyte is not ours.
	dhcpFileMax = 1 << 20
	// dhcpSaveEvery is the least time between two writes: a lease that moves
	// at every renewal is on disk within it.
	dhcpSaveEvery = 10 * time.Second
	// dhcpSaveRetryMax is the longest wait before another try at a write that
	// failed: 10 s, doubling.
	dhcpSaveRetryMax = 5 * time.Minute
	// dhcpSaveLast is the longest a stop waits for the disk.
	dhcpSaveLast = 2 * time.Second

	dhcpFileVersion = 1
	dhcpInfinite    = 0xffffffff * time.Second // dhcp.Lease's infinite Duration
)

// dhcpKeepOnStop: a stop keeps the leases that are on disk. False gives them
// all back. (A var so that a test can flip it; nothing else does.)
var dhcpKeepOnStop = true

// dhcpFile is version 1 of the file. A field a later version adds is ignored by
// this one; a later version number is not read.
type dhcpFile struct {
	Version int               `json:"version"`
	Leases  []json.RawMessage `json:"leases"`
}

type dhcpFileLease struct {
	Interface string `json:"interface"`
	VLAN      uint16 `json:"vlan,omitempty"`
	MAC       string `json:"mac"`
	ClientID  string `json:"clientID,omitempty"` // hex of the raw option 61
	Address   string `json:"address"`
	Router    string `json:"router,omitempty"`
	Server    string `json:"server,omitempty"`
	Obtained  string `json:"obtained"`
	Renew     string `json:"renew,omitempty"`
	Rebind    string `json:"rebind,omitempty"`
	Expires   string `json:"expires,omitempty"` // absent: an infinite lease
}

// encodeDHCPLeases is the file for recs. The instants are the wall clock's
// reading now less the time each lease has run, which is the monotonic
// reading when there is one: a clock set since the lease began does not move
// them. They are to the second, UTC.
func encodeDHCPLeases(recs []runner.DHCPRecord, now time.Time) []byte {
	f := struct {
		Version int             `json:"version"`
		Leases  []dhcpFileLease `json:"leases"`
	}{dhcpFileVersion, []dhcpFileLease{}}
	at := func(t time.Time) string { return t.UTC().Truncate(time.Second).Format(time.RFC3339) }
	for _, r := range recs {
		l := r.Lease
		began := now.Add(-now.Sub(l.Since))
		e := dhcpFileLease{Interface: r.If.Device, VLAN: r.If.VLAN, MAC: net.HardwareAddr(r.MAC[:]).String(),
			ClientID: hex.EncodeToString([]byte(r.ClientID)), Address: l.Addr.String(), Obtained: at(began)}
		if l.Router.IsValid() {
			e.Router = l.Router.String()
		}
		if l.Server.IsValid() {
			e.Server = l.Server.String()
		}
		if l.Duration != dhcpInfinite {
			e.Renew, e.Rebind, e.Expires = at(began.Add(l.T1)), at(began.Add(l.T2)), at(began.Add(l.Duration))
		}
		f.Leases = append(f.Leases, e)
	}
	b, _ := json.MarshalIndent(f, "", " ")
	return append(b, '\n')
}

// LoadDHCPLeases reads the leases a daemon kept. Nothing in the file is a
// reason not to start: what cannot be read is a warning and no lease, one
// entry that cannot be used is skipped with a warning, and a lease that has run
// out by now is not read. A lease dated after now is: a machine with no clock
// starts in the past, and the server confirms or refuses it either way.
func LoadDHCPLeases(stateDir string, now time.Time) []runner.DHCPRecord {
	if stateDir == "" {
		return nil
	}
	path := filepath.Join(stateDir, dhcpFileName)
	fail := func(err error) []runner.DHCPRecord {
		slog.Warn("dhcp: "+dhcpFileName+" cannot be read; the leases of before are not asked for", "file", path, "error", err)
		return nil
	}
	data, err := readDHCPFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	} else if err != nil {
		return fail(err)
	}
	if len(data) > dhcpFileMax {
		return fail(fmt.Errorf("more than %d bytes", dhcpFileMax))
	}
	var f dhcpFile
	if err := json.Unmarshal(data, &f); err != nil {
		return fail(err)
	}
	if f.Version != dhcpFileVersion {
		return fail(fmt.Errorf("version %d, this daemon reads %d", f.Version, dhcpFileVersion))
	}
	var out []runner.DHCPRecord
	seen := map[config.LogicalIf]bool{}
	for i, raw := range f.Leases {
		var e dhcpFileLease
		var rec runner.DHCPRecord
		err := json.Unmarshal(raw, &e)
		if err == nil {
			rec, err = e.record()
		}
		switch {
		case err != nil:
			slog.Warn("dhcp: a lease in "+dhcpFileName+" is not used", "entry", i+1, "interface", e.Interface, "error", err)
		case seen[rec.If]:
			slog.Warn("dhcp: a lease in "+dhcpFileName+" is not used", "entry", i+1, "interface", e.Interface,
				"error", errors.New("another lease is kept for the interface"))
		case rec.Lease.Duration != dhcpInfinite && !now.Before(rec.Lease.Since.Add(rec.Lease.Duration)):
			slog.Info("dhcp: a saved lease has run out; it is not asked for", "interface", e.Interface, "address", rec.Lease.Addr)
		default:
			seen[rec.If] = true
			out = append(out, rec)
		}
	}
	return out
}

// readDHCPFile reads the file, at most dhcpFileMax+1 bytes of it, and only if
// it is a plain file: a FIFO or a device where it should be is no reason for
// the daemon to wait (it is opened without waiting, and refused).
func readDHCPFile(path string) ([]byte, error) {
	fh, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	defer fh.Close()
	if st, err := fh.Stat(); err != nil {
		return nil, err
	} else if !st.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(fh, dhcpFileMax+1))
}

// dhcpUsable is whether a is an address a server gives a client or is one:
// not unspecified, loopback, multicast, link-local, the broadcast, nor class E.
func dhcpUsable(a netip.Addr) bool {
	return a.Is4() && a.IsGlobalUnicast() && a.As4()[0] < 240
}

// record is e as a DHCPRecord, or why it cannot be one.
func (e dhcpFileLease) record() (runner.DHCPRecord, error) {
	var r runner.DHCPRecord
	if e.Interface == "" || (e.VLAN > 4094 && e.Interface != config.IRBDevice) { // an irb unit goes to 65535
		return r, errors.New("no interface")
	}
	r.If = config.LogicalIf{Device: e.Interface, VLAN: e.VLAN}
	mac, err := net.ParseMAC(e.MAC)
	if err != nil || len(mac) != 6 {
		return r, fmt.Errorf("bad mac %q", e.MAC)
	}
	copy(r.MAC[:], mac)
	id, err := hex.DecodeString(e.ClientID)
	if err != nil || len(id) > 254 {
		return r, fmt.Errorf("bad clientID %q", e.ClientID)
	}
	r.ClientID = string(id)
	p, err := netip.ParsePrefix(e.Address)
	if err != nil || p.Bits() < 1 || !dhcpUsable(p.Addr()) {
		return r, fmt.Errorf("bad address %q", e.Address)
	}
	if p.Bits() < 31 { // the network and the broadcast address of its subnet are no one's
		a := p.Addr().As4()
		n := uint32(1)<<(32-p.Bits()) - 1
		if host := binary.BigEndian.Uint32(a[:]) & n; host == 0 || host == n {
			return r, fmt.Errorf("bad address %q", e.Address)
		}
	}
	l := dhcp.Lease{Addr: p}
	if e.Router != "" {
		if l.Router, err = netip.ParseAddr(e.Router); err != nil || !l.Router.Is4() {
			return r, fmt.Errorf("bad router %q", e.Router)
		}
		if l.Router.IsUnspecified() { // as the client reads an ACK: 0.0.0.0 is no router
			l.Router = netip.Addr{}
		}
	}
	if l.Server, err = netip.ParseAddr(e.Server); err != nil || !dhcpUsable(l.Server) {
		return r, fmt.Errorf("bad server %q", e.Server)
	}
	t := func(s string) (time.Time, error) { return time.Parse(time.RFC3339, s) }
	if l.Since, err = t(e.Obtained); err != nil {
		return r, fmt.Errorf("bad obtained %q", e.Obtained)
	}
	l.Duration = dhcpInfinite
	if e.Expires != "" {
		exp, err := t(e.Expires)
		if err != nil || !exp.After(l.Since) || exp.Sub(l.Since) >= dhcpInfinite { // no server gives a term that long
			return r, fmt.Errorf("bad expires %q", e.Expires)
		}
		l.Duration = exp.Sub(l.Since)
		// T1 and T2 as written when they are in order, else RFC 2131's.
		l.T1, l.T2 = l.Duration/2, l.Duration*7/8
		t1, err1 := t(e.Renew)
		t2, err2 := t(e.Rebind)
		if err1 == nil && err2 == nil && l.Since.Before(t1) && t1.Before(t2) && t2.Before(exp) {
			l.T1, l.T2 = t1.Sub(l.Since), t2.Sub(l.Since)
		}
	}
	r.Lease = l
	return r, nil
}

// dhcpSaver keeps the file up to date. It takes no lock of the engine's or
// the runner's: changed and last are called with the runner's DHCP lock held,
// and the disk is slow. The writing is one goroutine, started by the first
// change; the first change after a quiet time is written at once, then no
// more than one write in dhcpSaveEvery, with the last word. A write that fails
// is said once and tried again after 10 s, doubling up to dhcpSaveRetryMax.
type dhcpSaver struct {
	path  string
	write func(path string, data []byte, private bool) error
	after func(time.Duration) <-chan time.Time
	now   func() time.Time

	mu      sync.Mutex // the last list told, whether the loop runs, whether it is over
	want    []runner.DHCPRecord
	running bool
	over    bool
	wake    chan struct{}
	done    chan struct{}

	fmu    sync.Mutex // the disk: what is on it, and the failures
	read   bool
	onDisk []byte // what the file holds, nil when it does not exist
	failed bool
}

func newDHCPSaver(path string) *dhcpSaver {
	return &dhcpSaver{path: path, write: atomicWrite, after: time.After, now: time.Now,
		wake: make(chan struct{}, 1), done: make(chan struct{})}
}

// changed is the runner's word: these are the leases to keep now.
func (s *dhcpSaver) changed(recs []runner.DHCPRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.over {
		return
	}
	s.want = recs
	if !s.running {
		s.running = true
		go s.run()
	}
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// close ends the writing; what was told is not written after it.
func (s *dhcpSaver) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.over {
		s.over = true
		close(s.done)
	}
}

func (s *dhcpSaver) run() {
	retry := dhcpSaveEvery
	for {
		select {
		case <-s.wake:
		case <-s.done:
			return
		}
		for { // until the file has what was told
			s.mu.Lock()
			recs := s.want
			s.mu.Unlock()
			wrote, err := s.save(recs)
			if err == nil && !wrote {
				break
			}
			wait := dhcpSaveEvery
			if err != nil {
				wait, retry = retry, min(retry*2, dhcpSaveRetryMax)
			} else {
				retry = dhcpSaveEvery
			}
			select {
			case <-s.after(wait):
			case <-s.done:
				return
			}
		}
	}
}

// load reads what is on disk, once. Under fmu.
func (s *dhcpSaver) load() {
	if !s.read {
		s.read = true
		data, err := readDHCPFile(s.path)
		switch {
		case errors.Is(err, os.ErrNotExist):
			s.onDisk = nil
		case err != nil || len(data) > dhcpFileMax:
			s.onDisk = []byte{0} // something that is not what would be written: it is written over
		default:
			s.onDisk = data
			s.setAsideNewer(data)
		}
	}
}

// setAsideNewer puts a file of a newer version out of the way, once, under
// another name, before this daemon writes its own: going back to the newer
// daemon finds its leases. Under fmu.
func (s *dhcpSaver) setAsideNewer(data []byte) {
	var f struct {
		Version int `json:"version"`
	}
	if json.Unmarshal(data, &f) != nil || f.Version <= dhcpFileVersion {
		return
	}
	to := fmt.Sprintf("%s.v%d", s.path, f.Version)
	if err := os.Rename(s.path, to); err != nil {
		slog.Warn("dhcp: "+dhcpFileName+" is of a newer version and cannot be put aside; it is written over", "file", s.path, "error", err)
		return
	}
	slog.Warn("dhcp: "+dhcpFileName+" is of a newer version; it is put aside, and a file of this version is written", "file", to)
	s.onDisk = nil
}

// needs is whether recs is not what the file has: no lease and no file is as
// it should be. Under fmu.
func (s *dhcpSaver) needs(recs []runner.DHCPRecord) bool {
	if len(recs) == 0 && s.onDisk == nil {
		return false
	}
	return !bytes.Equal(s.onDisk, encodeDHCPLeases(recs, s.now()))
}

// save writes recs unless the file has them: wrote is whether it tried, and
// err the disk's.
func (s *dhcpSaver) save(recs []runner.DHCPRecord) (wrote bool, err error) {
	s.fmu.Lock()
	defer s.fmu.Unlock()
	s.mu.Lock()
	over := s.over
	s.mu.Unlock()
	if over { // the stop has had the last word: a list older than it is not written
		return false, nil
	}
	return s.saveLocked(recs)
}

func (s *dhcpSaver) saveLocked(recs []runner.DHCPRecord) (wrote bool, err error) {
	s.load()
	if !s.needs(recs) {
		return false, nil
	}
	data := encodeDHCPLeases(recs, s.now())
	if err := s.write(s.path, data, true); err != nil {
		if !s.failed {
			s.failed = true
			slog.Warn("dhcp: the lease could not be saved; a restart will not find it, and the daemon tries again",
				"file", s.path, "error", err)
		}
		return true, err
	}
	s.onDisk = data
	if s.failed {
		s.failed = false
		slog.Info("dhcp: the leases are saved again", "file", s.path)
	}
	return true, nil
}

// last is the runner's word at a stop: these are the leases, and are they on
// disk? They are written now if they are not, and it answers true only when
// they are, within dhcpSaveLast: a stop does not wait for a disk that does not
// answer, and gives the leases back.
func (s *dhcpSaver) last(recs []runner.DHCPRecord) bool {
	keep := dhcpKeepOnStop // once, here: the goroutine below can outlive the call
	s.mu.Lock()
	s.want = recs
	s.mu.Unlock()
	s.close() // what the loop would still write is older than this
	// The write ends with the leases on disk, or it does not: then the file
	// is not left to bring back, at the next start, a lease that the stop
	// gives back (the server is told it is over). A write that ends after the
	// stop gave up on it removes what it wrote.
	var mu sync.Mutex
	var decided, gaveUp bool
	res := make(chan error, 1)
	go func() {
		s.fmu.Lock()
		defer s.fmu.Unlock()
		var err error
		if keep {
			s.read = false // the file may have been taken away since: look
			_, err = s.saveLocked(recs)
		} else {
			err = errors.New("the leases are given back")
		}
		mu.Lock()
		decided = true
		if err != nil || gaveUp {
			s.removeLocked()
			err = errors.Join(err, errors.New("not kept"))
		}
		mu.Unlock()
		res <- err
	}()
	select {
	case err := <-res:
		return err == nil
	case <-s.after(dhcpSaveLast):
		mu.Lock()
		if decided { // the write ended just now: its answer is the answer
			mu.Unlock()
			return <-res == nil
		}
		gaveUp = true
		mu.Unlock()
		slog.Warn("dhcp: the disk did not answer in time; the leases are given back", "file", s.path)
		return false
	}
}

// removeLocked takes the file away, as well as it can. Under fmu.
func (s *dhcpSaver) removeLocked() {
	if fi, err := os.Lstat(s.path); err != nil || !fi.Mode().IsRegular() {
		return
	}
	if err := os.Remove(s.path); err == nil || errors.Is(err, os.ErrNotExist) {
		s.onDisk = nil
	}
}
