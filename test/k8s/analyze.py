#!/usr/bin/env python3
# Post-process a cyclonus run's per-case truth tables (docs/DESIGN-K8S-NETPOL.md
# P4). Cyclonus scores a (src,dst) PAIR as wrong if ANY protocol/port cell
# mismatches, so a single unsupported protocol (SCTP service DNAT) can mark an
# otherwise-correct case as failed. This tool re-scores at the CELL level and
# separates the signal:
#   - off-diagonal TCP/UDP mismatches  = the honest NetworkPolicy signal
#   - diagonal (self-via-service) cells = loopback/hairpin (cyclonus ignores)
#   - SCTP mismatches                   = the kube-proxy SCTP-service gap
#
# Usage: analyze.py <cyclonus.out>
import re, sys, collections

PROTOS = ['SCTP80', 'SCTP81', 'TCP80', 'TCP81', 'UDP80', 'UDP81']
DESTS = ['x/a', 'x/b', 'x/c', 'y/a', 'y/b', 'y/c', 'z/a', 'z/b', 'z/c']


def grab(block, label):
    seg = block.split(label, 1)
    if len(seg) < 2:
        return None
    rows = {}
    for line in seg[1].splitlines():
        m = re.match(r'\|\s*([xyz]/[abc])\s*\|(.*)\|', line)
        if m:
            rows[m.group(1)] = [c.strip().split() for c in m.group(2).split('|')]
            if len(rows) == 9:
                break
    return rows if len(rows) == 9 else None


def main(path):
    txt = open(path).read()
    parts = re.split(r'starting test case #(\d+)', txt)
    # parts = [pre, '1', body1, '2', body2, ...]
    cases = list(zip(parts[1::2], parts[2::2]))
    tot = collections.Counter()
    offending = []  # cases with a REAL off-diagonal TCP/UDP mismatch
    n_cases = 0
    n_cyclonus_wrong = 0
    for num, body in cases:
        exp = grab(body, "Expected combined:")
        act = None
        for lab in ("kube results, try 1:", "kube results, try 0:"):
            act = grab(body, lab)
            if act:
                break
        if not exp or not act:
            continue
        n_cases += 1
        if "Discrepancy found" in body:
            n_cyclonus_wrong += 1
        case_off = []
        for si, src in enumerate(DESTS):
            for di in range(9):
                e, a = exp[src][di], act[src][di]
                if len(e) != 6 or len(a) != 6:
                    continue
                for pi, proto in enumerate(PROTOS):
                    if e[pi] == a[pi]:
                        continue
                    diag = (si == di)
                    if proto.startswith('SCTP'):
                        tot['sctp_diag' if diag else 'sctp_off'] += 1
                    else:
                        if diag:
                            tot['tcpudp_diag'] += 1
                        else:
                            tot['tcpudp_off'] += 1
                            case_off.append(f"{src}->{DESTS[di]} {proto}: exp={e[pi]} act={a[pi]}")
        if case_off:
            offending.append((num, case_off))

    print(f"cases parsed: {n_cases}")
    print(f"cyclonus raw verdict: {n_cases - n_cyclonus_wrong}/{n_cases} passed, {n_cyclonus_wrong} failed")
    print()
    print("cell-level mismatch counts:")
    print(f"  off-diagonal TCP/UDP (the real policy signal): {tot['tcpudp_off']}")
    print(f"  off-diagonal SCTP    (SCTP-service gap):        {tot['sctp_off']}")
    print(f"  diagonal  TCP/UDP    (self-via-svc, ignored):   {tot['tcpudp_diag']}")
    print(f"  diagonal  SCTP       (self-via-svc, ignored):   {tot['sctp_diag']}")
    print()
    adj_pass = n_cases - len(offending)
    print(f"ADJUSTED verdict (off-diagonal TCP/UDP only): {adj_pass}/{n_cases} cases clean")
    if offending:
        print(f"\n{len(offending)} cases with REAL off-diagonal TCP/UDP mismatches:")
        for num, cells in offending[:20]:
            print(f"  case #{num}: {len(cells)} cells, e.g. {cells[:3]}")
    else:
        print("\nNo off-diagonal TCP/UDP mismatches in ANY case — TCP/UDP NetworkPolicy conformant.")


if __name__ == "__main__":
    main(sys.argv[1] if len(sys.argv) > 1 else "cyclonus-default.out")
