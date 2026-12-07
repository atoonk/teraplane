#!/usr/bin/env python3
"""Categorize folded perf stacks from the teraplane router into cycle buckets.

Classification is leaf-based: the deepest stack frame matching a rule wins
(so time inside ip4InputFn counts as ipv4 parsing even though the graph
scheduler is above it in the stack). RX/TX context comes from the rest of
the stack (recvmmsg vs sendmmsg path)."""
import sys, re
from collections import defaultdict

def ctx(frames):
    s = ";".join(frames)
    if re.search(r"recvmmsg|packet_recvmsg|readBatch|\.Read", s):
        return "rx"
    if re.search(r"sendmmsg|packet_sendmsg|writeIDs|\.Send|\.Write", s):
        return "tx"
    return "?"


# net_rx_action/__napi_poll/process_backlog appear in TWO unrelated datapaths and
# used to be lumped under a veth-TX label, which made per-batch NAPI dispatch
# unreadable on the wire benchmarks (it silently inflated the veth bucket and was
# the basis of a wrong "NAPI is only ~12%" conclusion). Disambiguate on the rest
# of the stack: a veth/loopback/tun frame anywhere means this really is in-context
# delivery to a peer namespace; an ixgbe/xsk frame means it is the real softirq
# poll loop driving the NIC.
def napi_ctx(frames):
    s = ";".join(frames)
    if re.search(r"veth|loopback|tun_net_xmit|process_backlog|netif_rx", s) and \
       not re.search(r"ixgbe|xsk|xdp", s):
        return "tx: veth xmit + peer-ns rx (kernel, in-context)"
    return "napi/softirq dispatch (kernel, PER-BATCH)"


FRAME_RULES = [
    # --- AF_XDP / XSK / driver, split by whether the cost is amortized over a
    # --- batch (NAPI poll, flush, kick) or paid once per packet (rcv, dma sync,
    # --- driver loop body). That split IS the question these profiles answer, so
    # --- it must come before any coarser rule that would shadow it.
    (r"net_rx_action|__napi_poll|napi_complete|napi_schedule|__do_softirq|do_softirq|irq_exit|handle_softirqs",
     lambda f: napi_ctx(f)),
    (r"__xsk_map_flush|xsk_flush|xdp_do_flush|xsk_tx_release|xsk_tx_completed|xsk_sendmsg|xsk_generic_xmit",
     lambda f: "xsk flush/kick (kernel, PER-BATCH)"),
    (r"xsk_poll", lambda f: "idle wait (poll)"),
    # DMA sync was matched by NO rule and fell into "everything else"; on ixgbe zc
    # it is a real per-packet cost (xp_dma_sync_for_cpu_slow).
    (r"xp_dma_sync|dma_sync_single|dma_unmap|dma_map_page|swiotlb",
     lambda f: "dma sync/map (kernel, per-packet)"),
    (r"__xsk_rcv|xsk_rcv|__xsk_map_redirect|xsk_buff|xp_alloc|xp_raw|xskq_|xdp_return|bpf_prog_run_xdp|xdp_rxq|xsk_",
     lambda f: "xsk ring/umem (kernel, per-packet)"),
    (r"ixgbe_xmit_zc|ixgbe_xmit_xdp|ixgbe_clean_xdp|ixgbe_clean_tx|ixgbe_tx",
     lambda f: "ixgbe driver tx (kernel, per-packet)"),
    (r"ixgbe_poll|ixgbe_clean_rx|ixgbe_run_xdp|ixgbe_irq|ixgbe_alloc_rx|ixgbe_",
     lambda f: "ixgbe driver rx (kernel, per-packet)"),
    (r"copy_user|_copy_to_iter|_copy_from_iter|copyout|copyin|skb_copy_datagram|memcpy_from_msg|csum_and_copy", lambda f: f"{ctx(f)}: packet copy (kernel)"),
    (r"alloc_skb|kmalloc|kmem_cache|kfree_skb|skb_release|consume_skb|skb_free_head|sock_alloc_send|sock_wfree|page_frag|slab", lambda f: f"{ctx(f)}: skb alloc/free (kernel)"),
    # NOTE: net_rx_action/__napi/napi_/do_softirq used to be listed here too. They
    # are now classified above by napi_ctx(), which routes them to this same label
    # when the stack is genuinely a veth/loopback delivery and to the per-batch
    # NAPI bucket when it is the NIC softirq loop.
    (r"veth_xmit|dev_queue_xmit|__dev_xmit|netif_rx|process_backlog|loopback_xmit|dev_hard_start|eth_type_trans|netif_receive", lambda f: "tx: veth xmit + peer-ns rx (kernel, in-context)"),
    (r"packet_rcv|tpacket_rcv|packet_recvmsg|recvmmsg|sock_recvmsg|skb_recv_datagram|__skb_try_recv", lambda f: "rx: recvmmsg other (kernel)"),
    (r"packet_sendmsg|packet_snd|sendmmsg|sock_sendmsg|packet_parse_headers", lambda f: "tx: sendmmsg other (kernel)"),
    (r"ppoll|do_poll|poll_schedule", lambda f: "idle wait (ppoll)"),
    (r"entry_SYSCALL|do_syscall|syscall_exit|syscall_return|__x64_sys_|ksys_|fget|fput|__fdget|sockfd_lookup|import_iovec|iovec_from_user|copy_msghdr|__sys_recvmmsg|__sys_sendmmsg|audit_|apparmor|security_socket", lambda f: f"{ctx(f)}: syscall plumbing (kernel)"),
    (r"asm_sysvec|irq_entries|sysvec_apic|__irq_exit|hrtimer_interrupt|tick_sched", lambda f: "interrupts/timers"),
    (r"ethInputFn|classifyEthernet", lambda f: "ethernet parsing (user)"),
    (r"ip4InputFn|validateIPv4|ChecksumValid", lambda f: "ipv4 parse+validate incl csum verify (user)"),
    (r"ip4LookupFn|lookupIPv4|FIB", lambda f: "route lookup (user)"),
    (r"ip4RewriteFn|ip6RewriteFn|rewriteIPv4", lambda f: "rewrite: ttl/csum/macs (user)"),
    # Kernel netfilter (nf_conntrack / iptables / nf_nat) — often active on the
    # veth flows unless the CNI disables it. Bucketed as kernel, ABOVE the Go
    # feature rules so kernel "conntrack" symbols never mislabel as userspace.
    (r"nf_conntrack|__nf_ct|nf_hook|nf_nat|ipt_do_table|ip6t_do_table|nft_|ipv4_conntrack|tcp_packet", lambda f: "netfilter conntrack/nat (kernel)"),
    # K8s pod-datapath feature nodes (M3): policy, NAT, Maglev LB. Matched on the
    # exact Go Fn names (capitalized as in the source) so they never collide with
    # kernel netfilter symbols. Kept above the generic runtime/scheduler rules so
    # a leaf inside them attributes to the feature, not the graph frame above it.
    (r"AclInput6?Fn|AclOutput6?Fn|dataplane\.matchACL|dataplane\.evalTerm", lambda f: "acl / network-policy (user)"),
    (r"Nat44Fn|dataplane\.natTranslate", lambda f: "nat44 (user)"),
    (r"Lb4Fn|Lb6Fn|Lb4RevFn|Lb6RevFn|dataplane\.\w*[Mm]aglev|dataplane\.lookupBackend", lambda f: "maglev lb (user)"),
    (r"PolicyFn|dataplane\.\w*[Cc]onntrack|dataplane\.ctLookup|dataplane\.\w*[Ss]essionTable", lambda f: "endpoint-policy + conntrack (user)"),
    (r"vlanFromAux|parseAux|readVlanAux", lambda f: "rx: vlan/aux cmsg walk (user)"),
    (r"txFn|writeIDs|MultiPort\)\.Write", lambda f: "tx bookkeeping: iovec setup, per-port runs (user)"),
    (r"readBatch|MultiPort\)\.Read|\)\.sweep|BufferPool|PacketBuffer\)\.Reset|dropFn", lambda f: "rx bookkeeping: alloc, iovec setup, meta (user)"),
    (r"EnqueueByNext|GetFrame|PutFrame|SendFrame|RunPending|RunVector|dataplane\.\(\*Node", lambda f: "graph scheduler + frames (user)"),
    (r"Syscall6|RawSyscall", lambda f: f"{ctx(f)}: syscall plumbing (kernel)"),
    (r"^runtime\.|asyncPreempt|morestack|mcall|gogo|systemstack", lambda f: "go runtime"),
]

# --mega collapses the fine buckets into the architectural question's four
# cost classes: attachment (kernel skb/veth/ring) vs boundary (syscall) vs
# copy vs the userspace forwarding graph. This is the E2 headline split.
MEGA = "--mega" in sys.argv

# --cadence prints the per-batch vs per-packet split of the kernel datapath. This
# is the AF_XDP question: amortizable dispatch vs irreducible per-packet work.
CADENCE = "--cadence" in sys.argv


def mega_of(name):
    if "copy" in name:
        return "copy (kernel)"
    if "syscall plumbing" in name:
        return "boundary: syscall crossing (kernel)"
    if "netfilter" in name:
        return "netfilter conntrack/nat (kernel)"
    if "idle" in name or "ppoll" in name:
        return "idle (ppoll)"
    if "interrupts" in name:
        return "interrupts/timers"
    if "(user)" in name and "cmsg" not in name:
        return "userspace forwarding graph"
    if "cmsg" in name:
        return "userspace forwarding graph"  # aux/vlan parse is our code
    if "kernel" in name:
        return "attachment: skb/veth/ring (kernel)"
    return "other (gen/sink app, go runtime)"


buckets = defaultdict(int)
total = 0
for line in sys.stdin:
    stack, _, cnt = line.rstrip().rpartition(" ")
    cnt = int(cnt)
    total += cnt
    frames = stack.split(";")
    cat = "everything else"
    for fr in reversed(frames):  # leaf first
        done = False
        for pat, mk in FRAME_RULES:
            if re.search(pat, fr):
                cat = mk(frames)
                done = True
                break
        if done:
            break
    buckets[mega_of(cat) if MEGA else cat] += cnt

for name, cnt in sorted(buckets.items(), key=lambda kv: -kv[1]):
    print(f"{100.0*cnt/total:6.2f}%  {name}")

if CADENCE:
    # The central question for the tunnel-vs-raw-forward gap: is the kernel-side
    # cost paid once per BATCH (amortizable by delivering bigger batches, i.e. a
    # cadence problem we can fix in userspace) or once per PACKET (irreducible
    # without changing the attachment)? Anything not clearly kernel datapath is
    # excluded so the ratio is not diluted by app/idle time.
    per_batch = sum(c for n, c in buckets.items() if "PER-BATCH" in n)
    per_pkt = sum(c for n, c in buckets.items() if "per-packet" in n)
    denom = per_batch + per_pkt or 1
    print(f"\n  # of kernel datapath cycles (per-batch vs per-packet):")
    print(f"  {100.0*per_batch/denom:5.1f}%  PER-BATCH  (napi dispatch, xsk flush/kick) -- amortizable")
    print(f"  {100.0*per_pkt/denom:5.1f}%  PER-PACKET (driver loop, xsk rcv, dma sync) -- irreducible here")
    print(f"  (excluded from this ratio: {100.0*(total-denom)/(total or 1):.1f}% user graph, syscalls, copies, idle, app)")

if MEGA:
    attach = sum(c for n, c in buckets.items()
                 if any(k in n for k in ("attachment", "copy (kernel)", "boundary", "netfilter")))
    user = buckets.get("userspace forwarding graph", 0)
    denom = attach + user or 1
    print(f"\n  # of the packet-processing work (excludes idle/interrupts/app):")
    print(f"  {100.0*attach/denom:5.1f}%  ATTACHMENT (kernel skb/veth/ring + boundary + copy)")
    print(f"  {100.0*user/denom:5.1f}%  USERSPACE FORWARDING GRAPH (eth/ip4/lookup/rewrite/tx + features)")
