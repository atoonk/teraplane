package engine

// NetworkPolicy compiler (docs/DESIGN-K8S-NETPOL.md P3): the PURE half of the
// watch-side. compileNetpol translates a snapshot of Kubernetes objects
// (NetworkPolicies, Pods, Namespaces) into GENERIC desired dataplane state:
// peer sets (keyed by canonical selector, members are prefixes) and per-pod
// policy programs (rule lists referencing those keys). It allocates no IDs,
// calls nothing, and is deterministic for a given input — the diff-pusher
// (netpol_push.go) owns set-ID allocation and the dataplane calls.
//
// This is the layer boundary the design insists on: everything Kubernetes
// (labels, namespaces, selectors, policyTypes) stays HERE; the dataplane
// sees only interfaces, prefix sets, and programs.
//
// Semantics implemented (networking.k8s.io/v1):
//   - policy podSelector selects pods in the policy's namespace; empty {}
//     selects all pods there. A pod selected by ANY policy with a direction
//     in policyTypes is default-deny for that direction plus the additive
//     union of every selecting policy's rules.
//   - peers: podSelector (policy namespace), namespaceSelector (labels on
//     Namespace objects; empty {} = ALL namespaces), both = AND, ipBlock
//     with except (compiled by CIDR subtraction — the program model is
//     allow-only, so "except" becomes the prefix-set complement).
//   - a rule with no peers allows all sources/destinations for its ports;
//     a rule with no ports allows all ports/protocols for its peers;
//     a policyType with no rules at all is deny-all for that direction.
//   - ports: numeric, endPort ranges, protocol default TCP; NAMED ports
//     resolve against container ports — on the selected pod for ingress, as
//     the union over the peer set's pods for egress (per upstream semantics
//     named ports never match ipBlock peers).
//   - IPv4 today: pod IPs and ipBlocks compile their v4 members; the shapes
//     (netip everywhere, per-family membership) are dual-stack ready.

import (
	"fmt"
	"net/netip"
	"sort"
	"strings"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/labels"
)

// L4 protocol numbers for the compiled rules.
const protoSCTP uint8 = 132

// selKey canonically identifies a peer set: one distinct peer selector (or
// ipBlock) = one shared set, however many rules reference it.
type selKey string

// npRule is one compiled allow rule. Exactly one of peerKey (shared set) or
// peerInline (allow-all / singleton) is meaningful; peerKey "" = inline.
type npRule struct {
	peerKey    selKey
	peerInline netip.Prefix
	proto      uint8
	portLo     uint16
	portHi     uint16
}

// npProgram is one direction's desired program for one pod.
type npProgram struct {
	selected bool // direction present in some selecting policy's policyTypes
	rules    []npRule
}

// npDesired is the compiler output.
type npDesired struct {
	sets  map[selKey][]netip.Prefix  // sorted members
	progs map[netip.Addr]*npPodProgs // LOCAL pods only, by pod IP
}

type npPodProgs struct {
	ingress npProgram
	egress  npProgram
}

// compileNetpol is the pure compile: k8s snapshot in, desired state out.
func compileNetpol(pols []*netv1.NetworkPolicy, pods []*corev1.Pod, nss []*corev1.Namespace, nodeName string) *npDesired {
	d := &npDesired{sets: map[selKey][]netip.Prefix{}, progs: map[netip.Addr]*npPodProgs{}}
	pods = livePods(pods)
	c := &npCompiler{d: d, pods: pods, nss: nss}

	// deterministic policy order (rule append order must be stable for the
	// pusher's DeepEqual diff)
	sorted := append([]*netv1.NetworkPolicy(nil), pols...)
	sort.Slice(sorted, func(i, j int) bool {
		if sorted[i].Namespace != sorted[j].Namespace {
			return sorted[i].Namespace < sorted[j].Namespace
		}
		return sorted[i].Name < sorted[j].Name
	})

	for _, pol := range sorted {
		sel, err := metav1.LabelSelectorAsSelector(&pol.Spec.PodSelector)
		if err != nil {
			continue // malformed selector: skip the policy, never fail closed cluster-wide
		}
		hasIn, hasEg := policyDirections(pol)
		for _, pod := range pods {
			if pod.Namespace != pol.Namespace || pod.Spec.NodeName != nodeName {
				continue // programs exist only for pods with ports on THIS node
			}
			ip := podV4(pod)
			if !ip.IsValid() || !sel.Matches(labels.Set(pod.Labels)) {
				continue
			}
			pp := d.progs[ip]
			if pp == nil {
				pp = &npPodProgs{}
				d.progs[ip] = pp
			}
			if hasIn {
				pp.ingress.selected = true
				for _, r := range pol.Spec.Ingress {
					pp.ingress.rules = append(pp.ingress.rules, c.compileRule(pol, pod, r.Ports, r.From, true)...)
				}
			}
			if hasEg {
				pp.egress.selected = true
				for _, r := range pol.Spec.Egress {
					pp.egress.rules = append(pp.egress.rules, c.compileRule(pol, pod, r.Ports, r.To, false)...)
				}
			}
		}
	}
	return d
}

type npCompiler struct {
	d    *npDesired
	pods []*corev1.Pod
	nss  []*corev1.Namespace
}

// policyDirections resolves policyTypes with the upstream defaulting rule
// (absent: Ingress always; Egress iff an egress section is present).
func policyDirections(p *netv1.NetworkPolicy) (in, eg bool) {
	if len(p.Spec.PolicyTypes) == 0 {
		return true, len(p.Spec.Egress) > 0
	}
	for _, t := range p.Spec.PolicyTypes {
		switch t {
		case netv1.PolicyTypeIngress:
			in = true
		case netv1.PolicyTypeEgress:
			eg = true
		}
	}
	return
}

// compileRule expands one policy rule (peers x ports) for one selected pod.
// ingress=true resolves named ports on the selected pod itself; egress
// resolves them across the peer set's pods.
func (c *npCompiler) compileRule(pol *netv1.NetworkPolicy, pod *corev1.Pod, ports []netv1.NetworkPolicyPort, peers []netv1.NetworkPolicyPeer, ingress bool) []npRule {
	// peers -> (set key | inline prefix) list; no peers = allow all
	type peerRef struct {
		key    selKey
		inline netip.Prefix
	}
	var refs []peerRef
	if len(peers) == 0 {
		refs = []peerRef{{inline: netip.PrefixFrom(netip.IPv4Unspecified(), 0)}}
	}
	for _, pe := range peers {
		switch {
		case pe.IPBlock != nil:
			key := selKey("ipblock|" + pe.IPBlock.CIDR + "|" + strings.Join(pe.IPBlock.Except, ","))
			c.ensureSet(key, func() []netip.Prefix { return ipBlockMembers(pe.IPBlock) })
			refs = append(refs, peerRef{key: key})
		default:
			key := peerSelectorKey(pol.Namespace, pe)
			pe := pe
			c.ensureSet(key, func() []netip.Prefix { return c.selectorMembers(pol.Namespace, pe) })
			refs = append(refs, peerRef{key: key})
		}
	}

	// ports -> (proto, lo, hi) list; no ports = any proto any port
	type portRange struct {
		proto  uint8
		lo, hi uint16
	}
	var ranges []portRange
	if len(ports) == 0 {
		ranges = []portRange{{proto: 0}}
	}
	for _, np := range ports {
		proto := protoTCP
		if np.Protocol != nil {
			switch *np.Protocol {
			case corev1.ProtocolUDP:
				proto = protoUDP
			case corev1.ProtocolSCTP:
				proto = protoSCTP
			}
		}
		switch {
		case np.Port == nil:
			ranges = append(ranges, portRange{proto: proto}) // all ports of proto
		case np.Port.IntValue() > 0:
			lo := uint16(np.Port.IntValue())
			hi := lo
			if np.EndPort != nil && *np.EndPort >= int32(lo) {
				hi = uint16(*np.EndPort)
			}
			ranges = append(ranges, portRange{proto: proto, lo: lo, hi: hi})
		default: // NAMED port
			if ingress {
				if n, ok := namedPort(pod, np.Port.String(), proto); ok {
					ranges = append(ranges, portRange{proto: proto, lo: n, hi: n})
				}
			} else {
				// egress: union of resolutions across peer pods (named ports
				// never match ipBlock peers, per upstream)
				seen := map[uint16]bool{}
				for _, pe := range peers {
					if pe.IPBlock != nil {
						continue
					}
					for _, peerPod := range c.selectorPods(pol.Namespace, pe) {
						if n, ok := namedPort(peerPod, np.Port.String(), proto); ok && !seen[n] {
							seen[n] = true
							ranges = append(ranges, portRange{proto: proto, lo: n, hi: n})
						}
					}
				}
			}
		}
	}

	var out []npRule
	for _, ref := range refs {
		for _, pr := range ranges {
			out = append(out, npRule{peerKey: ref.key, peerInline: ref.inline,
				proto: pr.proto, portLo: pr.lo, portHi: pr.hi})
		}
	}
	return out
}

// ensureSet computes a set's membership once per compile (first reference).
func (c *npCompiler) ensureSet(key selKey, members func() []netip.Prefix) {
	if _, ok := c.d.sets[key]; !ok {
		c.d.sets[key] = members()
	}
}

// peerSelectorKey canonically encodes a selector peer.
func peerSelectorKey(policyNS string, pe netv1.NetworkPolicyPeer) selKey {
	var b strings.Builder
	b.WriteString("sel|")
	if pe.NamespaceSelector != nil {
		b.WriteString("ns=" + canonSelector(pe.NamespaceSelector))
	} else {
		b.WriteString("ns:" + policyNS) // pod-selector-only: scoped to the policy namespace
	}
	b.WriteString("|")
	if pe.PodSelector != nil {
		b.WriteString("pod=" + canonSelector(pe.PodSelector))
	}
	return selKey(b.String())
}

// canonSelector renders a LabelSelector deterministically (sorted terms).
func canonSelector(s *metav1.LabelSelector) string {
	keys := make([]string, 0, len(s.MatchLabels))
	for k := range s.MatchLabels {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		parts = append(parts, k+"="+s.MatchLabels[k])
	}
	exprs := append([]metav1.LabelSelectorRequirement(nil), s.MatchExpressions...)
	sort.Slice(exprs, func(i, j int) bool {
		if exprs[i].Key != exprs[j].Key {
			return exprs[i].Key < exprs[j].Key
		}
		return exprs[i].Operator < exprs[j].Operator
	})
	for _, e := range exprs {
		vals := append([]string(nil), e.Values...)
		sort.Strings(vals)
		parts = append(parts, fmt.Sprintf("%s %s (%s)", e.Key, e.Operator, strings.Join(vals, ",")))
	}
	return "{" + strings.Join(parts, ";") + "}"
}

// livePods drops pods that have finished. A Succeeded or Failed pod keeps its
// status.podIP in the API long after its sandbox is gone, but the address is
// no longer its own: the IPAM released it and the next pod may already hold it.
// Kept as a selector member, a finished pod admitted whichever pod got its IP
// next (a Completed role=trusted job's address went to an unlabeled pod, which
// was then allowed in); kept as a policy target, its program, keyed by IP,
// collided with the new owner's.
func livePods(pods []*corev1.Pod) []*corev1.Pod {
	out := make([]*corev1.Pod, 0, len(pods))
	for _, p := range pods {
		if podFinished(p) {
			continue
		}
		out = append(out, p)
	}
	return out
}

func podFinished(p *corev1.Pod) bool {
	return p.Status.Phase == corev1.PodSucceeded || p.Status.Phase == corev1.PodFailed
}

// selectorPods lists the pods a selector peer matches (any node, any live
// phase with an IP — remote pods are exactly why sets are cluster-wide).
func (c *npCompiler) selectorPods(policyNS string, pe netv1.NetworkPolicyPeer) []*corev1.Pod {
	var nsNames map[string]bool
	if pe.NamespaceSelector != nil {
		nsSel, err := metav1.LabelSelectorAsSelector(pe.NamespaceSelector)
		if err != nil {
			return nil
		}
		nsNames = map[string]bool{}
		for _, ns := range c.nss {
			if nsSel.Matches(labels.Set(ns.Labels)) {
				nsNames[ns.Name] = true
			}
		}
	}
	var podSel labels.Selector = labels.Everything()
	if pe.PodSelector != nil {
		s, err := metav1.LabelSelectorAsSelector(pe.PodSelector)
		if err != nil {
			return nil
		}
		podSel = s
	}
	var out []*corev1.Pod
	for _, p := range c.pods {
		if nsNames != nil {
			if !nsNames[p.Namespace] {
				continue
			}
		} else if p.Namespace != policyNS {
			continue
		}
		if podSel.Matches(labels.Set(p.Labels)) {
			out = append(out, p)
		}
	}
	return out
}

// selectorMembers renders a selector peer's membership as sorted /32s.
func (c *npCompiler) selectorMembers(policyNS string, pe netv1.NetworkPolicyPeer) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range c.selectorPods(policyNS, pe) {
		if ip := podV4(p); ip.IsValid() {
			out = append(out, netip.PrefixFrom(ip, 32))
		}
	}
	sortPrefixes(out)
	return out
}

// ipBlockMembers compiles cidr-minus-except into member prefixes.
func ipBlockMembers(b *netv1.IPBlock) []netip.Prefix {
	cidr, err := netip.ParsePrefix(b.CIDR)
	if err != nil || !cidr.Addr().Is4() {
		return nil // v6 ipBlocks: dual-stack phase
	}
	var excepts []netip.Prefix
	for _, e := range b.Except {
		if p, err := netip.ParsePrefix(e); err == nil && p.Addr().Is4() {
			excepts = append(excepts, p.Masked())
		}
	}
	out := subtractCIDR(cidr.Masked(), excepts)
	sortPrefixes(out)
	return out
}

// subtractCIDR returns c minus every except, as a minimal prefix cover
// (recursive halving; each except costs at most ~2*32 prefixes).
func subtractCIDR(c netip.Prefix, excepts []netip.Prefix) []netip.Prefix {
	for _, e := range excepts {
		if e.Bits() <= c.Bits() && e.Contains(c.Addr()) {
			return nil // c entirely excluded
		}
	}
	overlap := false
	for _, e := range excepts {
		if e.Bits() > c.Bits() && c.Contains(e.Addr()) {
			overlap = true
			break
		}
	}
	if !overlap {
		return []netip.Prefix{c}
	}
	// split c in half and recurse
	b := c.Bits() + 1
	lo := netip.PrefixFrom(c.Addr(), b)
	u := be32of(c.Addr()) | 1<<(31-c.Bits())
	hi := netip.PrefixFrom(netip.AddrFrom4([4]byte{byte(u >> 24), byte(u >> 16), byte(u >> 8), byte(u)}), b)
	return append(subtractCIDR(lo, excepts), subtractCIDR(hi, excepts)...)
}

func be32of(a netip.Addr) uint32 {
	b := a.As4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

// namedPort resolves a container port name (+protocol) on one pod.
func namedPort(pod *corev1.Pod, name string, proto uint8) (uint16, bool) {
	for _, ctr := range pod.Spec.Containers {
		for _, p := range ctr.Ports {
			if p.Name != name || p.ContainerPort <= 0 {
				continue
			}
			cp := protoTCP
			switch p.Protocol {
			case corev1.ProtocolUDP:
				cp = protoUDP
			case corev1.ProtocolSCTP:
				cp = protoSCTP
			}
			if cp == proto {
				return uint16(p.ContainerPort), true
			}
		}
	}
	return 0, false
}

// podV4 returns a pod's IPv4 address (dual-stack: the v6 twin comes with the
// v6 dataplane phase).
func podV4(p *corev1.Pod) netip.Addr {
	for _, ip := range append([]corev1.PodIP{{IP: p.Status.PodIP}}, p.Status.PodIPs...) {
		if a, err := netip.ParseAddr(ip.IP); err == nil && a.Is4() {
			return a
		}
	}
	return netip.Addr{}
}

func sortPrefixes(p []netip.Prefix) {
	sort.Slice(p, func(i, j int) bool {
		if c := p[i].Addr().Compare(p[j].Addr()); c != 0 {
			return c < 0
		}
		return p[i].Bits() < p[j].Bits()
	})
}
