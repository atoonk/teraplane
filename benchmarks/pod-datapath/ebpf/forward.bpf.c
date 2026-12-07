// Minimal in-kernel pod-to-pod L3 forwarder for the K8s-datapath attachment
// baseline (experiment E4, docs/RESULTS-K8S-DATAPATH). Attached at TCX ingress
// on the host-side veth ends. It does the SAME forwarding decision as teraplane's
// bare "uniform" path (parse eth+IPv4, drop non-IP, decrement TTL with an
// incremental checksum update, rewrite src/dst MAC) and then redirects the
// packet to the egress pod, so the ONLY thing that differs from the userspace
// arms is the attachment: this never leaves the kernel.
//
// Two redirect modes (selected at load time via cfg_map[0]) isolate where the
// in-kernel advantage comes from:
//   bpf_redirect_peer(out) - injects straight into out's PEER (the pod eth0 in
//     the destination namespace), skipping out's egress AND the peer's RX
//     softirq. This is Cilium's path.
//   bpf_redirect(out)      - egress out normally: still pays the second veth
//     xmit + peer RX softirq. Same "never left the kernel", one more veth hop.
//
// Next hop is a per-ingress-ifindex map entry (a two-entry FIB), matching the
// teraplane uniform case. A bpf_fib_lookup variant is a separate parity experiment,
// not this floor.
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <linux/pkt_cls.h>
#include <linux/if_packet.h> // PACKET_HOST
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_endian.h>

char _license[] SEC("license") = "GPL";

struct fwd_entry {
	__u32 out_ifindex; // host-side veth whose PEER is the egress pod's eth0
	__u8  dmac[6];     // egress pod eth0 MAC (so its stack accepts PACKET_HOST)
	__u8  smac[6];     // egress host-veth MAC (the gateway's source MAC)
};

// key = ingress ifindex (the host veth the frame arrived on)
struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, struct fwd_entry);
} fwd_map SEC(".maps");

// cfg[0] = use_peer (1 = redirect_peer, 0 = plain redirect)
// cfg[1] = change_type (1 = call bpf_skb_change_type(PACKET_HOST); older-kernel guardrail)
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 4);
	__type(key, __u32);
	__type(value, __u32);
} cfg_map SEC(".maps");

// cnt[0]=forwarded  cnt[1]=drop_parse  cnt[2]=drop_ttl  cnt[3]=no_fib
struct {
	__uint(type, BPF_MAP_TYPE_ARRAY);
	__uint(max_entries, 8);
	__type(key, __u32);
	__type(value, __u64);
} cnt_map SEC(".maps");

static __always_inline void bump(__u32 i)
{
	__u64 *v = bpf_map_lookup_elem(&cnt_map, &i);
	if (v)
		__sync_fetch_and_add(v, 1);
}

SEC("tcx/ingress")
int fwd_ingress(struct __sk_buff *skb)
{
	void *data = (void *)(long)skb->data;
	void *data_end = (void *)(long)skb->data_end;

	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		bump(1);
		return TC_ACT_OK;
	}
	if (eth->h_proto != bpf_htons(ETH_P_IP))
		return TC_ACT_OK; // non-IP (ARP/IPv6): leave it to the normal stack

	struct iphdr *ip = (void *)(eth + 1);
	if ((void *)(ip + 1) > data_end) {
		bump(1);
		return TC_ACT_OK;
	}

	__u32 in = skb->ingress_ifindex;
	struct fwd_entry *fe = bpf_map_lookup_elem(&fwd_map, &in);
	if (!fe) {
		bump(3);
		return TC_ACT_OK; // not one of our veths: normal stack
	}

	if (ip->ttl <= 1) {
		bump(2);
		return TC_ACT_OK; // let the stack emit Time Exceeded
	}

	// Decrement TTL and fix the IPv4 header checksum incrementally (RFC1624).
	// TTL is the high byte and protocol the low byte of the 16-bit word at
	// offset 8; decrementing TTL changes that word by -0x0100. All direct
	// packet writes happen before any packet-modifying helper so the verifier
	// keeps data/data_end valid.
	__u16 old_word = ((__u16)ip->ttl << 8) | ip->protocol;
	ip->ttl -= 1;
	__u16 new_word = ((__u16)ip->ttl << 8) | ip->protocol;

	__builtin_memcpy(eth->h_dest, fe->dmac, 6);
	__builtin_memcpy(eth->h_source, fe->smac, 6);

	bpf_l3_csum_replace(skb, ETH_HLEN + __builtin_offsetof(struct iphdr, check),
			    bpf_htons(old_word), bpf_htons(new_word), 2);

	// Guardrail (kernels < 6.15): a peer-redirected skb may need its pkt_type
	// forced to PACKET_HOST for the destination stack to accept it. Off by
	// default; we test empirically whether 6.8 needs it and only enable if so.
	__u32 k1 = 1;
	__u32 *ct = bpf_map_lookup_elem(&cfg_map, &k1);
	if (ct && *ct)
		bpf_skb_change_type(skb, PACKET_HOST);

	bump(0);

	__u32 k0 = 0;
	__u32 *peer = bpf_map_lookup_elem(&cfg_map, &k0);
	if (peer && *peer)
		return bpf_redirect_peer(fe->out_ifindex, 0);
	return bpf_redirect(fe->out_ifindex, 0);
}
