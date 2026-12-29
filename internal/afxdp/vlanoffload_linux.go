package afxdp

// VLAN offload reconciliation: an AF_XDP socket reads the frame the driver put
// in the UMEM, and nothing else. If the NIC lifted the 802.1Q tag out of that
// frame first, the tag is gone as far as WE are concerned, so a frame that
// belongs to a subinterface is classified to the parent port instead.
//
// "As far as we are concerned" is the precise claim. The kernel does have
// bpf_xdp_metadata_rx_vlan_tag (6.8+), but it needs three things this stack
// does not have: a driver that implements the kfunc (ixgbe does not), a UMEM
// registered with headroom (go-afxdp registers zero), and an XDP program that
// stashes the tag with bpf_xdp_adjust_meta (the stock redirect program does
// not). So recovery is closed to us today, not impossible in principle -- and
// on a NIC that does implement it, this file is worth revisiting.
//
// AF_PACKET is immune and that is why this went unnoticed for so long: the
// kernel hands the tag back out of band (tp_vlan_tci / PACKET_AUXDATA) and the
// afpacket backend reinserts it into the frame before the graph ever sees it.
// The AF_XDP backend deliberately delivers frames as-is, because tags are
// "the graph's business" -- true, but only if they are still there.
//
// A physical IPv6 trial found this the hard way. eno2 carried VLAN 2154 with a
// BGP peer on it; the peer's global address sat `incomplete` for ever while its
// link-local was `reachable`, and the session never left ACTIVE. Nothing was
// dropped and no counter moved: the neighbour WAS learned, just under the
// parent port's key, which nothing looks up. A static neighbour "fixed" it,
// which is how it got misread as a neighbour-discovery bug for a while.
//
// Two features do it, and both are on by default on every NIC family we run:
//
//   - rx-vlan-hw-parse (ethtool's `rxvlan`) strips the tag. Traffic flows, but
//     the subinterface's addresses, ACLs and NAT rules never apply. Subtle.
//   - rx-vlan-filter drops any VLAN the KERNEL has not registered, and the
//     dataplane owns the VLANs so the kernel has registered none of them. Total
//     silence on the VLAN, with no counter anywhere because the frames never
//     arrive.
//
// docs-site/configuration/interfaces.mdx has told operators to turn both off
// by hand since before this code existed. That is not enough on its own: the
// setting does not survive a reboot, so a box comes back deaf with a config
// that still validates -- the same reasoning that made reconcileQueues change
// the NIC rather than merely refuse. So turn them off, say so, and put them
// back on close.

import (
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"unsafe"
)

const (
	ethtoolGSSetInfo = 0x00000037
	ethtoolGStrings  = 0x0000001b
	ethtoolGFeatures = 0x0000003a
	ethtoolSFeatures = 0x0000003b

	ethSSFeatures = 4  // ETH_SS_FEATURES
	ethGStringLen = 32 // ETH_GSTRING_LEN
)

// vlanOffloadNames are the ethtool feature names that must be OFF on a port
// carrying 802.1Q subinterfaces, in the order they are reported.
//
// Named, not bit-numbered, on purpose: netdev feature bits are an internal
// kernel enum with no ABI guarantee, so the index of any given feature has to
// be read back from the driver's own string set. Hard-coding a number would
// work on the kernel it was written against and silently disable something
// else on the next one.
var vlanOffloadNames = []string{"rx-vlan-hw-parse", "rx-vlan-filter"}

// stagOffloadNames are the same two for the 802.1ad service tag. A port that
// carries a pair needs all four off, in one call and in this order: bnxt and
// ice tie the two families together, and a request for one that leaves the
// other on is refused or answered with the other one changed.
var stagOffloadNames = []string{"rx-vlan-stag-hw-parse", "rx-vlan-stag-filter"}

// vlanOffloadFlag maps the kernel's internal feature name to the shorthand the
// documentation and the operator's muscle memory both use.
//
// One thing has three names: the string set calls it rx-vlan-hw-parse,
// `ethtool -k` prints rx-vlan-offload, and the conventional `ethtool -K`
// spelling is rxvlan. Modern ethtool accepts ALL THREE on the command line
// (measured on 6.7), so this is not about the others failing -- it is that
// docs-site/configuration/interfaces.mdx tells operators `rxvlan off`, and a
// log line that says something different reads like a different setting.
var vlanOffloadFlag = map[string]string{
	"rx-vlan-hw-parse": "rxvlan",
	"rx-vlan-filter":   "rx-vlan-filter",

	"rx-vlan-stag-hw-parse": "rx-vlan-stag-hw-parse",
	"rx-vlan-stag-filter":   "rx-vlan-stag-filter",
}

// ethtoolFlags renders the -K argument list for a set of features.
func ethtoolFlags(names []string) string {
	var b []string
	for _, n := range names {
		f, ok := vlanOffloadFlag[n]
		if !ok {
			f = n
		}
		b = append(b, f+" off")
	}
	return strings.Join(b, " ")
}

// vlanOffloadWhy explains each one in the terms an operator cares about: what
// breaks, not what the flag is called.
var vlanOffloadWhy = map[string]string{
	"rx-vlan-hw-parse": "the NIC strips the 802.1Q tag, so tagged frames are " +
		"classified to the parent port and the subinterface's addresses, ACLs " +
		"and NAT rules never apply",
	"rx-vlan-filter": "the NIC drops VLANs the kernel has not registered, and " +
		"the dataplane registers none, so tagged frames never arrive at all",
	"rx-vlan-stag-hw-parse": "the NIC strips the 802.1ad service tag, so a frame behind " +
		"two tags is classified without its outer one and the pair's addresses, " +
		"ACLs and NAT rules never apply",
	"rx-vlan-stag-filter": "the NIC drops service tags the kernel has not registered, " +
		"and the dataplane registers none, so frames behind two tags never arrive at all",
}

// featureState is one ethtool feature as the driver reports it.
type featureState struct {
	active     bool
	changeable bool // available and not fixed
}

// decideVlanOffloads is the whole policy, kept pure so it can be tested
// without a NIC.
//
// Returns the features to turn off and the ones that are on but cannot be
// changed. A fixed-on offload is not a failure to correct -- some virtual
// devices report rx-vlan-filter fixed-on and pass tagged frames anyway -- so it
// is reported for the caller to mention, not to refuse over. Refusing would
// take out a working box on the strength of a flag.
func decideVlanOffloads(have map[string]featureState, hasVLANs, hasStacked bool) (turnOff, stuck []string) {
	if !hasVLANs && !hasStacked {
		return nil, nil // a port with no subinterfaces has no tag to lose
	}
	names := vlanOffloadNames
	if hasStacked {
		// the S-tag ones too, after the C-tag ones, for one ethtool call
		names = append(append([]string(nil), vlanOffloadNames...), stagOffloadNames...)
	}
	for _, name := range names {
		st, known := have[name]
		if !known || !st.active {
			continue
		}
		if st.changeable {
			turnOff = append(turnOff, name)
		} else {
			stuck = append(stuck, name)
		}
	}
	return turnOff, stuck
}

// --- ethtool features -------------------------------------------------------

// featureNames reads the driver's ETH_SS_FEATURES string set, which is the
// only authoritative mapping from feature name to bit position.
func featureNames(ifname string) ([]string, error) {
	// struct ethtool_sset_info { u32 cmd; u32 reserved; u64 sset_mask; u32 data[]; }
	var info [20]byte
	*(*uint32)(unsafe.Pointer(&info[0])) = ethtoolGSSetInfo
	*(*uint64)(unsafe.Pointer(&info[8])) = 1 << ethSSFeatures
	if err := ethtoolCmd(ifname, info[:]); err != nil {
		return nil, err
	}
	// sset_mask comes back cleared if the set is unsupported; data[0] is the
	// count only when the bit survived.
	if *(*uint64)(unsafe.Pointer(&info[8])) == 0 {
		return nil, fmt.Errorf("driver reports no feature string set")
	}
	n := int(*(*uint32)(unsafe.Pointer(&info[16])))
	if n <= 0 || n > 1024 {
		return nil, fmt.Errorf("implausible feature count %d", n)
	}

	// struct ethtool_gstrings { u32 cmd; u32 string_set; u32 len; u8 data[]; }
	buf := make([]byte, 12+n*ethGStringLen)
	*(*uint32)(unsafe.Pointer(&buf[0])) = ethtoolGStrings
	*(*uint32)(unsafe.Pointer(&buf[4])) = ethSSFeatures
	*(*uint32)(unsafe.Pointer(&buf[8])) = uint32(n)
	if err := ethtoolCmd(ifname, buf); err != nil {
		return nil, err
	}
	names := make([]string, n)
	for i := 0; i < n; i++ {
		s := buf[12+i*ethGStringLen : 12+(i+1)*ethGStringLen]
		if k := strings.IndexByte(string(s), 0); k >= 0 {
			s = s[:k]
		}
		names[i] = string(s)
	}
	return names, nil
}

// featureBlocks is the number of 32-bit blocks needed for n features.
func featureBlocks(n int) int { return (n + 31) / 32 }

// getFeatures reads the active/available state of every feature.
func getFeatures(ifname string) (map[string]featureState, []string, error) {
	names, err := featureNames(ifname)
	if err != nil {
		return nil, nil, err
	}
	nb := featureBlocks(len(names))
	// struct ethtool_gfeatures { u32 cmd; u32 size; block features[]; }
	// block = { u32 available, requested, active, never_changed }
	buf := make([]byte, 8+nb*16)
	*(*uint32)(unsafe.Pointer(&buf[0])) = ethtoolGFeatures
	*(*uint32)(unsafe.Pointer(&buf[4])) = uint32(nb)
	if err := ethtoolCmd(ifname, buf); err != nil {
		return nil, nil, err
	}
	blockU32 := func(block, field int) uint32 {
		return *(*uint32)(unsafe.Pointer(&buf[8+block*16+field*4]))
	}
	out := make(map[string]featureState, len(names))
	for i, name := range names {
		if name == "" {
			continue
		}
		b, bit := i/32, uint32(1)<<(uint(i)%32)
		out[name] = featureState{
			active:     blockU32(b, 2)&bit != 0,
			changeable: blockU32(b, 0)&bit != 0 && blockU32(b, 3)&bit == 0,
		}
	}
	return out, names, nil
}

// setFeatures turns the named features on or off in one call.
func setFeatures(ifname string, names []string, all []string, on bool) error {
	idx := map[string]int{}
	for i, n := range all {
		idx[n] = i
	}
	nb := featureBlocks(len(all))
	// struct ethtool_sfeatures { u32 cmd; u32 size; block features[]; }
	// block = { u32 valid, requested }
	buf := make([]byte, 8+nb*8)
	*(*uint32)(unsafe.Pointer(&buf[0])) = ethtoolSFeatures
	*(*uint32)(unsafe.Pointer(&buf[4])) = uint32(nb)
	set := func(block, field int, v uint32) {
		p := (*uint32)(unsafe.Pointer(&buf[8+block*8+field*4]))
		*p |= v
	}
	for _, name := range names {
		i, ok := idx[name]
		if !ok {
			return fmt.Errorf("driver does not report a feature named %q", name)
		}
		b, bit := i/32, uint32(1)<<(uint(i)%32)
		set(b, 0, bit) // valid
		if on {
			set(b, 1, bit) // requested
		}
	}
	return ethtoolCmd(ifname, buf)
}

// --- reconcile / restore ----------------------------------------------------

type vlanTuning struct {
	ifname  string
	turned  []string // what we switched off, to switch back on
	allName []string // the driver's string set, cached for the restore
}

type vlanRef struct {
	t *vlanTuning
	n int
}

var (
	vlanMu   sync.Mutex
	vlanRefs = map[string]*vlanRef{}

	// The ethtool calls, as variables so a test can make a driver that
	// accepts a request and ignores it, or half-applies it.
	getFeaturesFn = getFeatures
	setFeaturesFn = setFeatures
)

// reconcileVlanOffloads turns off the RX VLAN offloads that would hide 802.1Q
// tags from the dataplane, and returns a handle that puts them back on close.
//
// A nil handle means nothing was changed, which is the common case: ports with
// no subinterfaces are skipped entirely, and a NIC already configured the way
// the documentation asks has nothing left to turn off.
//
// A veth DOES report rx-vlan-hw-parse on and changeable, which is what lets
// lab 432 exercise this code at all. What a veth cannot do is STRIP the tag on
// receive, so the lab can prove the enforcement runs but not that it matters --
// only a real NIC in native mode shows that half.
func reconcileVlanOffloads(ifname string, hasVLANs, hasStacked bool) (*vlanTuning, error) {
	if !hasVLANs && !hasStacked {
		return nil, nil
	}
	have, all, err := getFeaturesFn(ifname)
	if err != nil {
		// No ethtool view of the features (a virtual netdev, or an old
		// driver). Leave it alone rather than guess: on such a device there is
		// usually no offload to disable, and refusing here would take out
		// veth-based labs and containers for a setting they do not have.
		//
		// Warn, not Debug. This branch is only reachable when the port DOES
		// carry subinterfaces, so every occurrence means "tagged frames are
		// expected here and I could not verify the NIC will deliver them" --
		// which is precisely the silent misclassification this file exists to
		// prevent, and the one case where it stays silent.
		slog.Warn("afxdp: could not read the NIC's VLAN offload state; if it strips "+
			"802.1Q tags, tagged frames will be misclassified to the parent port",
			"iface", ifname, "err", err,
			"check", "ethtool -k "+ifname+" | grep rx-vlan")
		return nil, nil
	}
	turnOff, stuck := decideVlanOffloads(have, hasVLANs, hasStacked)
	for _, name := range stuck {
		slog.Warn("afxdp: a VLAN offload is on and cannot be turned off",
			"iface", ifname, "feature", name, "consequence", vlanOffloadWhy[name])
	}

	vlanMu.Lock()
	defer vlanMu.Unlock()
	// The refcount is checked BEFORE deciding there is nothing to do. A second
	// port on the same netdev reads the features as already off -- because the
	// first port turned them off -- so turnOff is empty for it. Returning here
	// would leave it holding no reference, and the first port's Close would
	// then re-enable the offload underneath it, silently. That is the bug this
	// refcount looks like it prevents, and until this ordering it did not.
	if ref, ok := vlanRefs[ifname]; ok {
		ref.n++ // another port on this interface already disabled them
		return ref.t, nil
	}
	if len(turnOff) == 0 {
		return nil, nil
	}
	journalRecord(journalEntry{Ifname: ifname, Kind: jVLAN, FeaturesOn: turnOff})
	if err := setFeaturesFn(ifname, turnOff, all, false); err != nil {
		// A driver that ties two families together may have changed one before
		// refusing the other: give back what we asked to turn off.
		giveBackVlanOffloads(ifname, turnOff, all)
		return nil, fmt.Errorf("afxdp %s: %s is enabled and this port carries VLAN "+
			"subinterfaces, so %s. Turning it off failed: %v. Run "+
			"`ethtool -K %s %s` -- note that is NOT persistent "+
			"across a reboot -- or bind this NIC with `driver afpacket`, which recovers "+
			"the tag from the kernel",
			ifname, strings.Join(turnOff, " and "), vlanOffloadWhy[turnOff[0]], err,
			ifname, ethtoolFlags(turnOff))
	}
	// Confirm rather than assume: a driver may accept the request and ignore it.
	if after, _, err := getFeaturesFn(ifname); err == nil {
		for _, name := range turnOff {
			if after[name].active {
				// The port does not open, so nothing would ever give the
				// others back: do it here.
				giveBackVlanOffloads(ifname, turnOff, all)
				return nil, fmt.Errorf("afxdp %s: asked the driver to disable %s and it "+
					"reports it still enabled; tagged traffic on this port would be "+
					"misclassified. Run `ethtool -K %s %s` and check the driver",
					ifname, name, ifname, ethtoolFlags([]string{name}))
			}
		}
	}
	t := &vlanTuning{ifname: ifname, turned: turnOff, allName: all}
	vlanRefs[ifname] = &vlanRef{t: t, n: 1}
	// Say it, and say the consequence: "disabled rx-vlan-hw-parse" on its own
	// reads like tuning rather than the correctness fix it is.
	slog.Warn("afxdp: disabled RX VLAN offloads to keep 802.1Q tags", "detail", t.String())
	return t, nil
}

// giveBackVlanOffloads turns back on what a failed reconcile turned off, and
// forgets the journal entry only if that worked: otherwise the entry stays for
// the recovery that runs when the daemon next starts.
func giveBackVlanOffloads(ifname string, turnedOff, all []string) {
	if err := setFeaturesFn(ifname, turnedOff, all, true); err != nil {
		slog.Warn("afxdp: could not give back the VLAN offloads turned off for a port that did not open",
			"iface", ifname, "err", err, "restore", "ethtool -K "+ifname+" "+strings.ReplaceAll(ethtoolFlags(turnedOff), " off", " on"))
		return
	}
	journalForget(ifname, jVLAN)
}

// restore puts the offloads back once the last port using the interface has
// closed. Safe on a nil receiver so callers need no check.
func (t *vlanTuning) restore() {
	if t == nil {
		return
	}
	vlanMu.Lock()
	defer vlanMu.Unlock()
	ref, ok := vlanRefs[t.ifname]
	// Match the handle, not just the name: Port.Close is documented idempotent,
	// so a stale second call must not decrement a reference a LATER port took
	// out on the same interface and re-enable the offload under it.
	if !ok || ref.t != t {
		return
	}
	if ref.n--; ref.n > 0 {
		return
	}
	delete(vlanRefs, t.ifname)
	_ = setFeaturesFn(t.ifname, t.turned, t.allName, true)
	journalForget(t.ifname, jVLAN)
}

func (t *vlanTuning) String() string {
	if t == nil {
		return ""
	}
	// What an operator needs at 3am, in order: which NIC, what changed, why it
	// had to, and the part that will surprise them.
	//
	// Deliberately NOT "not persistent across a reboot", which the queue twin
	// says and which is wrong here: this is re-applied on every bind, so there
	// is nothing to persist. The surprising behaviour is the other direction —
	// a clean shutdown puts the offload BACK, so anything else on this host
	// that depends on it being off must set it itself.
	return fmt.Sprintf("%s: %s off, because AF_XDP reads the frame as the driver left it "+
		"and a stripped tag is beyond the dataplane's reach (unlike afpacket, which "+
		"recovers it from the kernel). Re-applied on every bind; a clean shutdown "+
		"restores it. To hold it off independently of this daemon: `ethtool -K %s %s`",
		t.ifname, strings.Join(t.turned, " and "), t.ifname, ethtoolFlags(t.turned))
}
