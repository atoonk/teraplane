import re, sys, statistics, os, time

# Port of the campaign's syncanalyze.py (rounds 101-121). The ledgers and the
# freshness guard are preserved exactly; only the workdir is parameterized and
# a --csv emitter is appended. Human output stays grep-compatible
# (router RX|client RX|CONSERVATION|CPU:).
WORK = os.environ.get("WORK") or os.path.join(os.path.dirname(os.path.abspath(__file__)), "work")
P = lambda f: os.path.join(WORK, f)

# Freshness guard: a failed capture leaves the PREVIOUS rung's files in place
# and this script would silently re-analyze them, producing a byte-identical
# duplicate rung that looks like a real measurement (ring ladder rep3).
for _f in (P("s_t_b"), P("s_afx_b"), P("s_eth_b"), P("s_clientrx")):
    _age = time.time() - os.path.getmtime(_f)
    if _age > 180:
        print("*** STALE CAPTURE: %s is %.0fs old -- RUNG VOID, capture failed ***" % (_f, _age))
        sys.exit(2)

NIC = os.environ.get("RIG_NIC", "eno2")

def afx(f):
    d = {}
    for ln in open(f):
        m = re.match(NIC + r" q(\d+)\s+(.*)", ln)
        if not m:
            continue
        q = int(m.group(1)); d.setdefault(q, {})
        for k, v in re.findall(r"(\w+)=([0-9]+)", m.group(2)):
            d[q][k] = int(v)
    return d

def eth(f):
    per = {}; glob = {}
    for ln in open(f):
        m = re.match(r"tx(\d+)_(xsk_xmit|xsk_full):(\d+)", ln)
        if m:
            per.setdefault(int(m.group(1)), {})[m.group(2)] = int(m.group(3)); continue
        m = re.match(r"rx(\d+)_xsk_buff_alloc_err:(\d+)", ln)
        if m:
            per.setdefault(int(m.group(1)), {})["xskerr"] = int(m.group(2)); continue
        m = re.match(r"(tx_packets_phy|rx_packets_phy|rx_out_of_buffer|rx_discards_phy|rx_xsk_buff_alloc_err|rx_xsk_xdp_drop|rx_xsk_xdp_redirect):(\d+)", ln)
        if m:
            glob[m.group(1)] = int(m.group(2))
    return per, glob

def cpu(f):
    d = {}
    for ln in open(f):
        p = ln.split()
        if len(p) == 3 and p[0].startswith("cpu"):
            d[p[0]] = (int(p[1]), int(p[2]))
    return d

a, b = afx(P("s_afx_a")), afx(P("s_afx_b"))
try:
    ca, cb = cpu(P("s_cpu_a")), cpu(P("s_cpu_b"))
except Exception:
    ca, cb = {}, {}
ea, ga = eth(P("s_eth_a")); eb, gb = eth(P("s_eth_b"))
W = float(open(P("s_t_b")).read()) - float(open(P("s_t_a")).read())
crx = 0
try:
    crx = int(re.search(r"client_rx_delta=(\d+)", open(P("s_clientrx")).read()).group(1))
except Exception:
    pass
R = lambda x: int(x / W)
rows = []
for q in sorted(a):
    g = lambda k: b[q].get(k, 0) - a[q].get(k, 0)
    xm = eb.get(q, {}).get("xsk_xmit", 0) - ea.get(q, {}).get("xsk_xmit", 0)
    xf = eb.get(q, {}).get("xsk_full", 0) - ea.get(q, {}).get("xsk_full", 0)
    rows.append((q, R(g("idsin")), R(g("sendreq")), R(g("sendgot")), R(g("submitted")),
                 R(g("completed")), R(xm), R(g("ringfull")), R(xf), b[q].get("inflighthw", 0)))
T = lambda i: sum(r[i] for r in rows)
print("=== WINDOW %.3fs -- ALL COUNTERS SAME WINDOW ===" % W)
print("\nAGGREGATE rates/sec (the chain):")
rrx = R(gb.get("rx_packets_phy", 0) - ga.get("rx_packets_phy", 0))
names = ["router RX (offered)", "writeIDs in", "SendReq", "SendGot", "Submitted", "Completed", "txN_xsk_xmit"]
vals = [rrx, T(1), T(2), T(3), T(4), T(5), T(6)]
prev = None
for n, v in zip(names, vals):
    d = "" if prev is None else ("  <-- DROP %d (%.1f%%)" % (prev - v, 100 * (prev - v) / prev) if prev > 0 and v < prev * 0.995 else "  (=)")
    print("  %-14s %12d%s" % (n, v, d)); prev = v
print("  %-14s %12d   (router tx_phy: %d)" % ("client RX", int(crx / W), R(gb["tx_packets_phy"] - ga["tx_packets_phy"])))
oob = R(gb.get("rx_out_of_buffer", 0) - ga.get("rx_out_of_buffer", 0))
disc = R(gb.get("rx_discards_phy", 0) - ga.get("rx_discards_phy", 0))
print("  %-20s %12d   <-- SAME WINDOW" % ("rx_out_of_buffer", oob))
print("  %-20s %12d" % ("rx_discards_phy", disc))
# Conservation: everything that arrived either reached writeIDs or was dropped
# at the NIC ring. If this does not close, the window is NOT synchronized and
# the OOB number must not be quoted (the round-101 harness bug).
_acct = T(1) + oob + disc; _err = 100.0 * (rrx - _acct) / rrx if rrx else 0
print("  CONSERVATION: rx_phy %d = writeIDs %d + oob %d + disc %d = %d (residual %.1f%%) %s" % (
    rrx, T(1), oob, disc, _acct, _err, "OK" if abs(_err) < 5 else "*** WINDOW NOT SYNCHRONIZED ***"))
print("  ringfull/s=%d  xsk_full/s=%d" % (T(7), T(8)))
xd = R(gb.get("rx_xsk_xdp_drop", 0) - ga.get("rx_xsk_xdp_drop", 0))
xr = R(gb.get("rx_xsk_xdp_redirect", 0) - ga.get("rx_xsk_xdp_redirect", 0))
print("  %-20s %12d   <-- XSK RX ring had no room (consumer too slow)" % ("rx_xsk_xdp_drop", xd))
print("  %-20s %12d" % ("rx_xsk_xdp_redirect", xr))
if rrx:
    _a = xd + xr; print("  XSK LEDGER: rx_phy %d = redirect %d + xdp_drop %d = %d (residual %.1f%%) %s" % (
        rrx, xr, xd, _a, 100.0 * (rrx - _a) / rrx, "OK" if abs(100.0 * (rrx - _a) / rrx) < 5 else "*** INCOMPLETE ***"))
xe = R(gb.get("rx_xsk_buff_alloc_err", 0) - ga.get("rx_xsk_buff_alloc_err", 0))
print("  %-20s %12d   (per-queue sum below)" % ("rx_xsk_buff_alloc_err", xe))
# Worker RX-poll cadence: the ingest-side question. pkts/poll says whether a
# poll comes back full (worker is late) or nearly empty (worker is ahead).
tp = sum(b[q].get("polls", 0) - a[q].get("polls", 0) for q in a)
trx = sum(b[q].get("rx", 0) - a[q].get("rx", 0) for q in a)
tfe = sum(b[q].get("fill_empty", 0) - a[q].get("fill_empty", 0) for q in a)
print("\nRX POLL CADENCE: polls/s=%d  rx/s=%d  pkts/poll=%.1f  fill_empty/s=%d" % (
    R(tp), R(trx), (trx / tp if tp else 0), R(tfe)))
cpu_busy = 0.0
if ca and cb:
    tb = sum(cb[k][0] + cb[k][1] - ca[k][0] - ca[k][1] for k in cb if k in ca)
    bz = sum(cb[k][0] - ca[k][0] for k in cb if k in ca)
    per = [(100.0 * (cb[k][0] - ca[k][0]) / max(1, cb[k][0] + cb[k][1] - ca[k][0] - ca[k][1]), k) for k in cb if k in ca]
    per.sort(reverse=True)
    cpu_busy = 100.0 * bz / tb if tb else 0
    print("CPU: mean %.1f%% busy over %d cores, max core %.1f%% (%s)" % (
        cpu_busy, len(per), per[0][0], per[0][1]))
subs = [r[4] for r in rows if r[4] > 0]
print("\nSPREAD: active queues=%d/%d  max=%d mean=%d max/mean=%.2fx" % (
    len(subs), len(rows), max(subs) if subs else 0, statistics.mean(subs) if subs else 0,
    (max(subs) / statistics.mean(subs)) if subs else 0))
print("\nPER-QUEUE OOB (top 8 by xsk_buff_alloc_err): q  xskerr/s   rx/s  polls/s  pkts/poll")
qe = []
for q in sorted(a):
    e = R(eb.get(q, {}).get("xskerr", 0) - ea.get(q, {}).get("xskerr", 0))
    rr = b[q].get("rx", 0) - a[q].get("rx", 0); pp = b[q].get("polls", 0) - a[q].get("polls", 0)
    qe.append((e, q, R(rr), R(pp), (rr / pp if pp else 0)))
qe.sort(reverse=True)
for e, q, rr, pp, ratio in qe[:8]:
    print("  q%-2d %9d %8d %8d %9.1f" % (q, e, rr, pp, ratio))
print("  (spread across %d queues: max %d, min %d)" % (len(qe), qe[0][0] if qe else 0, qe[-1][0] if qe else 0))

# --csv: one machine-readable line for validate.sh/ab.sh to append to the
# results CSV (they prepend ts,commit,test). delivered comes from the client's
# bracketed NIC counter -- never from any sender's "sent".
if "--csv" in sys.argv:
    delivered = crx / W
    loss = 100.0 * (1 - delivered / rrx) if rrx else 0.0
    print("CSVROW,%.3f,%.3f,%.3f,%d,%.1f,%.1f" % (
        rrx / 1e6, delivered / 1e6, loss, oob, cpu_busy, _err))

# --- wireguard ledger (wireguard-100g addition) ------------------------------
# s_wg_a/s_wg_b are `teractl -json show wireguard` bracketing the same window.
# Decrypt dir: OuterRx ~= FastPathDecrypted + FastPathPunted, Failed=Unallowed=0,
# and for arm A Punted/OuterRx must stay under 1% (a punting fastpath is arm B
# in disguise). Encrypt dir: TxFastPathEncrypted dominant, error twins zero.
import json as _json
try:
    _wa = _json.load(open(P("s_wg_a")))
    _wb = _json.load(open(P("s_wg_b")))
    _ia = {i["interface"]: i for i in (_wa.get("result", _wa).get("interfaces") or [])}
    _ib = {i["interface"]: i for i in (_wb.get("result", _wb).get("interfaces") or [])}
    for name in sorted(_ib):
        if name not in _ia:
            continue
        A, B = _ia[name], _ib[name]
        d = lambda k: B.get(k, 0) - A.get(k, 0)
        orx, otx = d("outerRx"), d("outerTx")
        dec, pun = d("fastPathDecrypted"), d("fastPathPunted")
        fail, rep, unal = d("fastPathFailed"), d("fastPathReplayed"), d("fastPathUnallowed")
        enc, tpun = d("txFastPathEncrypted"), d("txFastPathPunted")
        terr = d("txFastPathNoSession") + d("txFastPathNoRoute") + d("txFastPathNonceExhausted") + d("txFastPathSendErr")
        print("\nWIREGUARD LEDGER (%s, window deltas):" % name)
        print("  outerRx=%d outerTx=%d  rx: decrypted=%d punted=%d failed=%d replayed=%d unallowed=%d"
              % (orx, otx, dec, pun, fail, rep, unal))
        print("  tx: encrypted=%d punted=%d err-sum=%d  innerRx=%d innerTx=%d"
              % (enc, tpun, terr, d("rxPackets"), d("txPackets")))
        problems = []
        if fail or unal:
            problems.append("failed/unallowed NONZERO")
        if rep:
            problems.append("REPLAYED NONZERO (silent loss at the DUT rx side)")
        if orx > 0 and dec == 0 and pun == 0:
            # ARM B (TERAPLANE_WG_FASTPATH=0): the inline path is compiled in
            # but switched off, so its counters are zero BY DESIGN and the rx
            # ledger has nothing to balance. Say so instead of crying OPEN --
            # a scary-looking flag on the arm that is supposed to look like
            # this teaches operators to ignore the flag that matters.
            print("  RX LEDGER: outerRx %d, fastpath counters all zero = SLOW PATH (arm B)" % orx)
        elif orx > 0:
            resid = 100.0 * (orx - dec - pun) / orx
            frac = 100.0 * pun / orx
            print("  RX LEDGER: outerRx %d = decrypted %d + punted %d (residual %.2f%%, punt %.2f%%) %s"
                  % (orx, dec, pun, resid, frac,
                     "OK" if abs(resid) < 5 else "*** OPEN ***"))
            if frac >= 1.0:
                problems.append("punt fraction %.1f%% >= 1%% (fastpath not engaging: arm B in disguise)" % frac)
        if terr:
            problems.append("tx error counters nonzero")
        if problems:
            print("  *** WG LEDGER PROBLEMS: " + "; ".join(problems) + " ***")
        else:
            print("  WG LEDGER: clean")
except FileNotFoundError:
    pass
except Exception as _e:
    print("\nWIREGUARD LEDGER: unreadable (%s)" % _e)
