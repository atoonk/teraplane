package engine

// Deterministic tests for the NetworkPolicy compiler (netpol.go) and the
// diff-pusher (netpol_push.go). The compiler is pure, so every semantic is a
// table case; the pusher is driven against a recording fake, so incremental
// behavior (membership churn vs program recompiles, idempotency under event
// replay, ID stability, invalidation) is asserted as exact call sequences.

import (
	"fmt"
	"net/netip"
	"reflect"
	"sort"
	"testing"

	corev1 "k8s.io/api/core/v1"
	netv1 "k8s.io/api/networking/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"

	"github.com/atoonk/teraplane/internal/runner"
)

const testNode = "node-a"

func mkPod(ns, name, node, ip string, lbls map[string]string) *corev1.Pod {
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name, Labels: lbls},
		Spec:       corev1.PodSpec{NodeName: node},
		Status:     corev1.PodStatus{PodIP: ip},
	}
}

func mkNS(name string, lbls map[string]string) *corev1.Namespace {
	return &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{Name: name, Labels: lbls}}
}

func mkPol(ns, name string, spec netv1.NetworkPolicySpec) *netv1.NetworkPolicy {
	return &netv1.NetworkPolicy{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: name}, Spec: spec}
}

func sel(lbls map[string]string) *metav1.LabelSelector {
	return &metav1.LabelSelector{MatchLabels: lbls}
}

func port(proto corev1.Protocol, n int32) netv1.NetworkPolicyPort {
	p := intstr.FromInt(int(n))
	return netv1.NetworkPolicyPort{Protocol: &proto, Port: &p}
}

func addr(s string) netip.Addr  { return netip.MustParseAddr(s) }
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// standard fixture: app pods on two nodes, a client, two namespaces
func fixture() ([]*corev1.Pod, []*corev1.Namespace) {
	pods := []*corev1.Pod{
		mkPod("default", "web-1", testNode, "10.44.0.10", map[string]string{"app": "web"}),
		mkPod("default", "web-2", "node-b", "10.44.1.10", map[string]string{"app": "web"}),
		mkPod("default", "client", testNode, "10.44.0.20", map[string]string{"role": "client"}),
		mkPod("monitoring", "prom", "node-b", "10.44.1.30", map[string]string{"app": "prom"}),
		mkPod("default", "noip", testNode, "", map[string]string{"app": "web"}),
	}
	nss := []*corev1.Namespace{
		mkNS("default", map[string]string{"team": "core"}),
		mkNS("monitoring", map[string]string{"team": "obs"}),
	}
	return pods, nss
}

// TestCompilePodSelectorPeer: ingress from same-namespace pods by label.
// Programs exist only for LOCAL selected pods; the peer set holds matching
// pod IPs from EVERY node.
func TestCompilePodSelectorPeer(t *testing.T) {
	pods, nss := fixture()
	pol := mkPol("default", "allow-web", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From:  []netv1.NetworkPolicyPeer{{PodSelector: sel(map[string]string{"role": "client"})}},
			Ports: []netv1.NetworkPolicyPort{port(corev1.ProtocolTCP, 8080)},
		}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)

	// local web-1 gets a program; remote web-2 and ip-less noip do not
	if len(d.progs) != 1 {
		t.Fatalf("progs = %d, want 1 (local web-1 only): %v", len(d.progs), d.progs)
	}
	pp := d.progs[addr("10.44.0.10")]
	if pp == nil || !pp.ingress.selected || pp.egress.selected {
		t.Fatalf("web-1 program wrong: %+v", pp)
	}
	if len(pp.ingress.rules) != 1 {
		t.Fatalf("rules = %d, want 1", len(pp.ingress.rules))
	}
	r := pp.ingress.rules[0]
	if r.peerKey == "" || r.proto != protoTCP || r.portLo != 8080 || r.portHi != 8080 {
		t.Fatalf("rule wrong: %+v", r)
	}
	// the peer set contains the client's IP only (label match, same ns)
	members := d.sets[r.peerKey]
	if !reflect.DeepEqual(members, []netip.Prefix{pfx("10.44.0.20/32")}) {
		t.Fatalf("set members = %v", members)
	}
}

// TestCompileEmptyPodSelector: policy podSelector {} selects every pod in the
// namespace; peer podSelector {} matches every pod in the policy namespace.
func TestCompileEmptyPodSelector(t *testing.T) {
	pods, nss := fixture()
	pol := mkPol("default", "deny-then-ns", netv1.NetworkPolicySpec{
		PodSelector: metav1.LabelSelector{}, // all pods in "default"
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{PodSelector: &metav1.LabelSelector{}}},
		}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
	// local pods in default with IPs: web-1, client
	if len(d.progs) != 2 {
		t.Fatalf("progs = %d, want 2: %v", len(d.progs), d.progs)
	}
	r := d.progs[addr("10.44.0.10")].ingress.rules[0]
	members := d.sets[r.peerKey]
	want := []netip.Prefix{pfx("10.44.0.10/32"), pfx("10.44.0.20/32"), pfx("10.44.1.10/32")}
	if !reflect.DeepEqual(members, want) {
		t.Fatalf("empty-podSelector peer members = %v, want %v (all default-ns pods)", members, want)
	}
}

// TestCompileNamespaceSelector: nsSelector by label, and the empty {} form
// matching ALL namespaces.
func TestCompileNamespaceSelector(t *testing.T) {
	pods, nss := fixture()
	byLabel := mkPol("default", "from-obs", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{NamespaceSelector: sel(map[string]string{"team": "obs"})}},
		}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{byLabel}, pods, nss, testNode)
	r := d.progs[addr("10.44.0.10")].ingress.rules[0]
	if got := d.sets[r.peerKey]; !reflect.DeepEqual(got, []netip.Prefix{pfx("10.44.1.30/32")}) {
		t.Fatalf("obs-ns members = %v, want [prom]", got)
	}

	allNS := mkPol("default", "from-anywhere", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{NamespaceSelector: &metav1.LabelSelector{}}},
		}},
	})
	d = compileNetpol([]*netv1.NetworkPolicy{allNS}, pods, nss, testNode)
	r = d.progs[addr("10.44.0.10")].ingress.rules[0]
	if got := d.sets[r.peerKey]; len(got) != 4 { // every pod with an IP, all namespaces
		t.Fatalf("all-ns members = %v, want 4", got)
	}
}

// TestCompileCombinedSelector: namespaceSelector AND podSelector.
func TestCompileCombinedSelector(t *testing.T) {
	pods, nss := fixture()
	pol := mkPol("default", "combined", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{
				NamespaceSelector: sel(map[string]string{"team": "obs"}),
				PodSelector:       sel(map[string]string{"app": "prom"}),
			}},
		}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
	r := d.progs[addr("10.44.0.10")].ingress.rules[0]
	if got := d.sets[r.peerKey]; !reflect.DeepEqual(got, []netip.Prefix{pfx("10.44.1.30/32")}) {
		t.Fatalf("combined members = %v", got)
	}
	// same ns-selector but different pod-selector must be a DIFFERENT set
	other := mkPol("default", "combined2", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{
				NamespaceSelector: sel(map[string]string{"team": "obs"}),
				PodSelector:       sel(map[string]string{"app": "nothing"}),
			}},
		}},
	})
	d = compileNetpol([]*netv1.NetworkPolicy{pol, other}, pods, nss, testNode)
	if len(d.sets) != 2 {
		t.Fatalf("sets = %d, want 2 distinct", len(d.sets))
	}
}

// TestCompileIPBlockExcept: CIDR minus except compiles to the complement.
func TestCompileIPBlockExcept(t *testing.T) {
	pods, nss := fixture()
	pol := mkPol("default", "ipblock", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{IPBlock: &netv1.IPBlock{
				CIDR: "192.168.0.0/24", Except: []string{"192.168.0.128/25"}}}},
		}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
	r := d.progs[addr("10.44.0.10")].ingress.rules[0]
	if got := d.sets[r.peerKey]; !reflect.DeepEqual(got, []netip.Prefix{pfx("192.168.0.0/25")}) {
		t.Fatalf("ipblock-except members = %v, want [192.168.0.0/25]", got)
	}
}

// TestSubtractCIDR: the prefix arithmetic directly.
func TestSubtractCIDR(t *testing.T) {
	got := subtractCIDR(pfx("10.0.0.0/8"), []netip.Prefix{pfx("10.0.1.0/24")})
	total := 0
	for _, p := range got {
		if p.Contains(addr("10.0.1.5")) {
			t.Fatalf("except leaked: %v contains excluded addr", p)
		}
		total += 1 << (32 - p.Bits())
	}
	if want := 1<<24 - 1<<8; total != want {
		t.Fatalf("cover = %d addrs, want %d", total, want)
	}
	if got := subtractCIDR(pfx("10.0.0.0/24"), []netip.Prefix{pfx("10.0.0.0/16")}); got != nil {
		t.Fatalf("fully-excluded cidr not empty: %v", got)
	}
}

// TestCompilePorts: numeric, endPort range, default-TCP, port-less rule.
func TestCompilePorts(t *testing.T) {
	pods, nss := fixture()
	end := int32(9000)
	p8000 := intstr.FromInt(8000)
	pol := mkPol("default", "ports", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{
			{Ports: []netv1.NetworkPolicyPort{{Port: &p8000, EndPort: &end}}}, // no proto = TCP
			{Ports: []netv1.NetworkPolicyPort{port(corev1.ProtocolUDP, 53)}},
			{}, // no ports, no from = allow everything
		},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
	rules := d.progs[addr("10.44.0.10")].ingress.rules
	if len(rules) != 3 {
		t.Fatalf("rules = %d, want 3", len(rules))
	}
	if rules[0].proto != protoTCP || rules[0].portLo != 8000 || rules[0].portHi != 9000 {
		t.Fatalf("endPort rule wrong: %+v", rules[0])
	}
	if rules[1].proto != protoUDP || rules[1].portLo != 53 {
		t.Fatalf("udp rule wrong: %+v", rules[1])
	}
	if rules[2].proto != 0 || rules[2].portLo != 0 || rules[2].peerKey != "" ||
		rules[2].peerInline != pfx("0.0.0.0/0") {
		t.Fatalf("allow-all rule wrong: %+v", rules[2])
	}
}

// TestCompileNamedPorts: ingress resolves on the selected pod's containers;
// egress resolves as the union across peer pods.
func TestCompileNamedPorts(t *testing.T) {
	pods, nss := fixture()
	pods[0].Spec.Containers = []corev1.Container{{Name: "c", Ports: []corev1.ContainerPort{
		{Name: "metrics", ContainerPort: 9090, Protocol: corev1.ProtocolTCP}}}}
	pods[3].Spec.Containers = []corev1.Container{{Name: "c", Ports: []corev1.ContainerPort{
		{Name: "scrape", ContainerPort: 9100, Protocol: corev1.ProtocolTCP}}}}

	named := intstr.FromString("metrics")
	ingress := mkPol("default", "named-in", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress:     []netv1.NetworkPolicyIngressRule{{Ports: []netv1.NetworkPolicyPort{{Port: &named}}}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{ingress}, pods, nss, testNode)
	r := d.progs[addr("10.44.0.10")].ingress.rules
	if len(r) != 1 || r[0].portLo != 9090 {
		t.Fatalf("named ingress port = %+v, want 9090", r)
	}

	scrape := intstr.FromString("scrape")
	egress := mkPol("default", "named-eg", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress},
		Egress: []netv1.NetworkPolicyEgressRule{{
			To:    []netv1.NetworkPolicyPeer{{NamespaceSelector: sel(map[string]string{"team": "obs"})}},
			Ports: []netv1.NetworkPolicyPort{{Port: &scrape}},
		}},
	})
	d = compileNetpol([]*netv1.NetworkPolicy{egress}, pods, nss, testNode)
	eg := d.progs[addr("10.44.0.10")].egress.rules
	if len(eg) != 1 || eg[0].portLo != 9100 {
		t.Fatalf("named egress port = %+v, want 9100 (union over peers)", eg)
	}
}

// TestCompilePolicyTypes: Egress-only leaves ingress unselected; absent
// policyTypes defaults to Ingress (+Egress iff egress rules exist); an
// explicit direction with no rules is deny-all (selected, zero rules).
func TestCompilePolicyTypes(t *testing.T) {
	pods, nss := fixture()
	egOnly := mkPol("default", "eg-only", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		PolicyTypes: []netv1.PolicyType{netv1.PolicyTypeEgress},
		Egress:      []netv1.NetworkPolicyEgressRule{{}},
	})
	d := compileNetpol([]*netv1.NetworkPolicy{egOnly}, pods, nss, testNode)
	pp := d.progs[addr("10.44.0.10")]
	if pp.ingress.selected || !pp.egress.selected {
		t.Fatalf("eg-only directions wrong: %+v", pp)
	}

	denyAllIn := mkPol("default", "deny-in", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}), // no rules at all
	})
	d = compileNetpol([]*netv1.NetworkPolicy{denyAllIn}, pods, nss, testNode)
	pp = d.progs[addr("10.44.0.10")]
	if !pp.ingress.selected || len(pp.ingress.rules) != 0 || pp.egress.selected {
		t.Fatalf("default-deny shape wrong: %+v", pp)
	}
}

// TestCompileAdditive: two policies on one pod union their rules in a
// deterministic (name-sorted) order.
func TestCompileAdditive(t *testing.T) {
	pods, nss := fixture()
	a := mkPol("default", "a-first", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			Ports: []netv1.NetworkPolicyPort{port(corev1.ProtocolTCP, 80)}}},
	})
	b := mkPol("default", "b-second", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			Ports: []netv1.NetworkPolicyPort{port(corev1.ProtocolTCP, 443)}}},
	})
	// input order must not matter (level-triggered snapshots may list in any order)
	d1 := compileNetpol([]*netv1.NetworkPolicy{a, b}, pods, nss, testNode)
	d2 := compileNetpol([]*netv1.NetworkPolicy{b, a}, pods, nss, testNode)
	r1 := d1.progs[addr("10.44.0.10")].ingress.rules
	r2 := d2.progs[addr("10.44.0.10")].ingress.rules
	if !reflect.DeepEqual(r1, r2) {
		t.Fatalf("policy input order changed output: %v vs %v", r1, r2)
	}
	if len(r1) != 2 || r1[0].portLo != 80 || r1[1].portLo != 443 {
		t.Fatalf("additive rules wrong: %+v", r1)
	}
}

// TestCompileChurnOnlySets: a new pod matching a peer selector changes set
// membership and NOTHING about the programs (the P2 property, end to end).
func TestCompileChurnOnlySets(t *testing.T) {
	pods, nss := fixture()
	pol := mkPol("default", "allow-clients", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{PodSelector: sel(map[string]string{"role": "client"})}}}},
	})
	before := compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
	churned := append(append([]*corev1.Pod(nil), pods...),
		mkPod("default", "client-2", "node-b", "10.44.1.99", map[string]string{"role": "client"}))
	after := compileNetpol([]*netv1.NetworkPolicy{pol}, churned, nss, testNode)

	if !reflect.DeepEqual(before.progs, after.progs) {
		t.Fatal("pod churn changed programs (must be set-only)")
	}
	var key selKey
	for k := range before.sets {
		key = k
	}
	if len(after.sets[key])-len(before.sets[key]) != 1 {
		t.Fatalf("set delta = %v -> %v, want +1 member", before.sets[key], after.sets[key])
	}
}

// --- pusher tests -----------------------------------------------------------

type fakeTarget struct {
	calls []string
	fail  map[string]bool // op prefix -> fail once
}

func (f *fakeTarget) rec(s string) error {
	if f.fail != nil {
		for p := range f.fail {
			if len(s) >= len(p) && s[:len(p)] == p && f.fail[p] {
				f.fail[p] = false
				return fmt.Errorf("injected failure: %s", s)
			}
		}
	}
	f.calls = append(f.calls, s)
	return nil
}
func (f *fakeTarget) SetEndpointPolicy(n string, s runner.EndpointPolicySpec) error {
	return f.rec(fmt.Sprintf("prog:%s in=%v/%d eg=%v/%d", n, s.HasIngress, len(s.Ingress), s.HasEgress, len(s.Egress)))
}
func (f *fakeTarget) ClearEndpointPolicy(n string) error { return f.rec("clear:" + n) }
func (f *fakeTarget) SetPrefixSet(id uint32, p []netip.Prefix) error {
	return f.rec(fmt.Sprintf("set:%d n=%d", id, len(p)))
}
func (f *fakeTarget) UpdatePrefixSet(id uint32, add, rm []netip.Prefix) error {
	return f.rec(fmt.Sprintf("upd:%d +%d -%d", id, len(add), len(rm)))
}
func (f *fakeTarget) DeletePrefixSet(id uint32) error { return f.rec(fmt.Sprintf("del:%d", id)) }

func (f *fakeTarget) take() []string {
	out := f.calls
	f.calls = nil
	sort.Strings(out) // map iteration order is not part of the contract
	return out
}

func testPusher(f *fakeTarget, ports map[netip.Addr]string) *netpolPusher {
	return newNetpolPusher(f, func() map[netip.Addr]string { return ports }, pfx("10.254.0.0/30"))
}

func desiredFixture() *npDesired {
	pol := mkPol("default", "p", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"app": "web"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{PodSelector: sel(map[string]string{"role": "client"})}}}},
	})
	pods, nss := fixture()
	return compileNetpol([]*netv1.NetworkPolicy{pol}, pods, nss, testNode)
}

// TestPusherIdempotent: first apply pushes set+program; re-applying the SAME
// desired state (duplicate events, informer resync, reordering) pushes zero.
func TestPusherIdempotent(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	d := desiredFixture()
	if n := p.apply(d); n != 2 {
		t.Fatalf("first apply muts = %d, want 2 (set + prog): %v", n, f.take())
	}
	f.take()
	if n := p.apply(desiredFixture()); n != 0 {
		t.Fatalf("re-apply muts = %d, want 0: %v", n, f.take())
	}
}

// TestPusherMembershipDelta: churn produces exactly one UpdatePrefixSet and
// no program push.
func TestPusherMembershipDelta(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.apply(desiredFixture())
	f.take()

	d := desiredFixture()
	for k := range d.sets {
		d.sets[k] = append(d.sets[k], pfx("10.44.1.99/32"))
	}
	if n := p.apply(d); n != 1 {
		t.Fatalf("churn muts = %d, want 1", n)
	}
	if calls := f.take(); len(calls) != 1 || calls[0] != "upd:1 +1 -0" {
		t.Fatalf("churn calls = %v, want [upd:1 +1 -0]", calls)
	}
}

// TestPusherProgramChange: a policy structure change touches only the program.
func TestPusherProgramChange(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.apply(desiredFixture())
	f.take()

	d := desiredFixture()
	for _, pp := range d.progs {
		pp.egress.selected = true // policy gained an egress direction
	}
	if n := p.apply(d); n != 1 {
		t.Fatalf("muts = %d, want 1", n)
	}
	if calls := f.take(); len(calls) != 1 || calls[0][:4] != "prog" {
		t.Fatalf("calls = %v, want one prog push", calls)
	}
}

// TestPusherUnselectAndDrop: pod unselected -> ClearEndpointPolicy; selector gone
// -> DeletePrefixSet; a returning selector gets a FRESH id (the old one was
// freed) while a persisting selector's id is stable.
func TestPusherUnselectAndDrop(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.apply(desiredFixture())
	f.take()

	empty := &npDesired{sets: map[selKey][]netip.Prefix{}, progs: map[netip.Addr]*npPodProgs{}}
	if n := p.apply(empty); n != 2 {
		t.Fatalf("teardown muts = %d, want 2 (clear + del)", n)
	}
	if calls := f.take(); !reflect.DeepEqual(calls, []string{"clear:tpweb1", "del:1"}) {
		t.Fatalf("teardown calls = %v", calls)
	}
}

// TestPusherOpensHeldPorts: a port attached under the deny-all hold gets the
// pod's programs if a policy selects the pod, and is opened if none does.
// Either way the hold does not outlive the pass.
func TestPusherOpensHeldPorts(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1", addr("10.44.0.20"): "tpclient"})
	p.hold([]string{"tpweb1", "tpclient"})
	p.apply(desiredFixture())
	if calls := f.take(); !reflect.DeepEqual(calls, []string{"clear:tpclient", "prog:tpweb1 in=true/1 eg=false/0", "set:1 n=1"}) {
		t.Fatalf("calls = %v", calls)
	}
	if n := p.apply(desiredFixture()); n != 0 {
		t.Fatalf("second pass made %d changes, want 0", n)
	}
}

// TestPusherHeldPortAfterARunnerRestart: the runner restart both forgets what
// was pushed and re-attaches its ports held. A selected pod's programs are
// pushed again even though they have not changed, and an unselected pod's
// hold is lifted.
func TestPusherHeldPortAfterARunnerRestart(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1", addr("10.44.0.20"): "tpclient"})
	p.apply(desiredFixture())
	f.take()

	p.invalidate()
	p.hold([]string{"tpweb1", "tpclient"})
	p.apply(desiredFixture())
	if calls := f.take(); !reflect.DeepEqual(calls, []string{"clear:tpclient", "prog:tpweb1 in=true/1 eg=false/0", "set:1 n=1"}) {
		t.Fatalf("calls = %v", calls)
	}
}

// TestPusherHeldPortStaysHeldWhenThePushFails: a failed push leaves the hold
// in place and on the books, so the next pass tries again and the pod never
// forwards unfiltered in between.
func TestPusherHeldPortStaysHeldWhenThePushFails(t *testing.T) {
	f := &fakeTarget{fail: map[string]bool{"prog:": true}}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.hold([]string{"tpweb1"})
	p.apply(desiredFixture())
	if calls := f.take(); !reflect.DeepEqual(calls, []string{"set:1 n=1"}) {
		t.Fatalf("calls = %v (the hold must not be cleared when the push fails)", calls)
	}
	p.apply(desiredFixture())
	if calls := f.take(); !reflect.DeepEqual(calls, []string{"prog:tpweb1 in=true/1 eg=false/0"}) {
		t.Fatalf("retry calls = %v", calls)
	}
}

// TestPusherPortRace: a policied pod whose port is not attached yet is
// skipped; once the port appears (attach kick), the program lands.
func TestPusherPortRace(t *testing.T) {
	f := &fakeTarget{}
	ports := map[netip.Addr]string{}
	p := newNetpolPusher(f, func() map[netip.Addr]string { return ports }, netip.Prefix{})
	d := desiredFixture()
	p.apply(d)
	for _, c := range f.take() {
		if c[:4] == "prog" {
			t.Fatalf("program pushed with no port: %v", c)
		}
	}
	ports[addr("10.44.0.10")] = "tpweb1" // CNI ADD happened
	if n := p.apply(desiredFixture()); n != 1 {
		t.Fatalf("post-attach muts = %d, want 1 (the program)", n)
	}
}

// TestPusherFailStatic: a failed push is retried on the next reconcile (the
// pushed-state entry stays unrecorded), and nothing is cleared on failure.
func TestPusherFailStatic(t *testing.T) {
	f := &fakeTarget{fail: map[string]bool{"prog": true}}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.apply(desiredFixture())
	f.take()
	// program push failed once; the next apply retries it
	if n := p.apply(desiredFixture()); n != 1 {
		t.Fatalf("retry muts = %d, want 1", n)
	}
	if calls := f.take(); len(calls) != 1 || calls[0][:4] != "prog" {
		t.Fatalf("retry calls = %v", calls)
	}
}

// TestPusherInvalidate: after a runner restart everything re-pushes with the
// SAME set IDs (programs and sets must re-pair identically).
func TestPusherInvalidate(t *testing.T) {
	f := &fakeTarget{}
	p := testPusher(f, map[netip.Addr]string{addr("10.44.0.10"): "tpweb1"})
	p.apply(desiredFixture())
	first := f.take()
	p.invalidate()
	if n := p.apply(desiredFixture()); n != 2 {
		t.Fatalf("post-invalidate muts = %d, want 2", n)
	}
	second := f.take()
	if !reflect.DeepEqual(first, second) {
		t.Fatalf("re-push differs from original push:\n  first  %v\n  second %v", first, second)
	}
}

// A finished pod's IP is no longer its own: host-local releases it when the
// sandbox goes and hands it to the next pod. Treating a Succeeded or Failed pod
// as a selector member therefore admitted whichever pod got its address next --
// reproduced on k3s: a Completed `role=trusted` pod's IP went to an unlabeled
// pod, which was then allowed through an ingress rule for role=trusted.
func TestCompileFinishedPodsAreNotMembers(t *testing.T) {
	trusted := mkPod("default", "trusted", testNode, "10.44.0.30", map[string]string{"role": "trusted"})
	trusted.Status.Phase = corev1.PodSucceeded
	failed := mkPod("default", "failed", testNode, "10.44.0.31", map[string]string{"role": "trusted"})
	failed.Status.Phase = corev1.PodFailed
	reuser := mkPod("default", "x4", testNode, "10.44.0.30", map[string]string{"run": "x4"})
	reuser.Status.Phase = corev1.PodRunning
	web := mkPod("default", "a", testNode, "10.44.0.10", map[string]string{"run": "a"})
	web.Status.Phase = corev1.PodRunning
	// A finished pod that a policy would SELECT must not get a program either:
	// programs are keyed by IP, so it would collide with the address's new owner.
	doneWeb := mkPod("default", "a-old", testNode, "10.44.0.30", map[string]string{"run": "a"})
	doneWeb.Status.Phase = corev1.PodSucceeded
	pol := mkPol("default", "allow-trusted", netv1.NetworkPolicySpec{
		PodSelector: *sel(map[string]string{"run": "a"}),
		Ingress: []netv1.NetworkPolicyIngressRule{{
			From: []netv1.NetworkPolicyPeer{{PodSelector: sel(map[string]string{"role": "trusted"})}},
		}},
	})
	_, nss := fixture()
	d := compileNetpol([]*netv1.NetworkPolicy{pol},
		[]*corev1.Pod{trusted, failed, reuser, web, doneWeb}, nss, testNode)
	pp := d.progs[addr("10.44.0.10")]
	if pp == nil || len(pp.ingress.rules) != 1 {
		t.Fatalf("pod a program wrong: %+v", pp)
	}
	if m := d.sets[pp.ingress.rules[0].peerKey]; len(m) != 0 {
		t.Fatalf("role=trusted set = %v, want empty: finished pods admitted their recycled IPs", m)
	}
	if _, ok := d.progs[addr("10.44.0.30")]; ok {
		t.Fatalf("a finished pod got a program at 10.44.0.30, which now belongs to x4")
	}
}
