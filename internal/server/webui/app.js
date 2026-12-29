'use strict';
// The status page. Everything here is a read of /api/v1/*: polled every two
// seconds for what moves (status, interfaces, rates, BGP), every five for the
// traffic tables, and once per commit for what the config decides (features,
// tables, the config text). Events arrive over /api/v1/events. No framework,
// no external requests, nothing is written.

const $ = (id) => document.getElementById(id);
const SVG = 'http://www.w3.org/2000/svg';
const SECONDS = 600; // samples the page keeps at one-second resolution

// ---- helpers -------------------------------------------------------------

async function api(path) {
  const r = await fetch('/api' + path, { cache: 'no-store' });
  if (!r.ok) throw new Error(path + ': HTTP ' + r.status);
  const j = await r.json();
  return j.result;
}

function human(v, unit) {
  if (v >= 1e9) return (v / 1e9).toFixed(2) + ' G' + unit;
  if (v >= 1e6) return (v / 1e6).toFixed(2) + ' M' + unit;
  if (v >= 1e3) return (v / 1e3).toFixed(1) + ' k' + unit;
  return Math.round(v) + ' ' + unit;
}
function bytes(v) {
  if (v >= 1 << 30) return (v / (1 << 30)).toFixed(2) + ' GiB';
  if (v >= 1 << 20) return (v / (1 << 20)).toFixed(1) + ' MiB';
  if (v >= 1 << 10) return (v / (1 << 10)).toFixed(1) + ' KiB';
  return v + ' B';
}
function count(v) { return Number(v).toLocaleString(); }
function duration(s) {
  s = Math.floor(s);
  if (s < 60) return s + 's';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + (s % 60) + 's';
  if (s < 86400) return Math.floor(s / 3600) + 'h ' + Math.floor((s % 3600) / 60) + 'm';
  return Math.floor(s / 86400) + 'd ' + Math.floor((s % 86400) / 3600) + 'h';
}
function el(tag, cls, text) {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = text;
  return e;
}
function td(text, cls) { return el('td', cls, text); }
function tbody(id) { return $(id).querySelector('tbody'); }
function fill(body, rows, emptyText) {
  body.replaceChildren();
  if (!rows.length) {
    const tr = el('tr', 'empty');
    const cell = td(emptyText);
    cell.colSpan = 8;
    tr.appendChild(cell);
    body.appendChild(tr);
    return;
  }
  for (const r of rows) body.appendChild(r);
}
function kv(container, pairs) {
  container.replaceChildren();
  for (const [k, v, cls] of pairs) {
    if (v === undefined || v === null || v === '') continue;
    const d = el('div');
    d.appendChild(el('span', 'k', k));
    d.appendChild(el('span', 'v' + (cls ? ' ' + cls : ''), String(v)));
    container.appendChild(d);
  }
}
function bar(frac, hot) {
  const outer = el('div', 'bar-outer');
  const inner = el('div', 'bar-inner' + (hot ? ' hot' : ''));
  inner.style.width = Math.max(0, Math.min(100, frac * 100)).toFixed(1) + '%';
  outer.appendChild(inner);
  return outer;
}
function setConn(state, text) {
  const c = $('conn');
  c.className = 'conn ' + state;
  c.textContent = text;
}

// ---- rates: a local ring merged from the daemon's ----------------------------

// Samples are keyed by their unix second. The first load takes the daemon's
// ten minutes; every poll after that takes the last few seconds and merges,
// so a page open for an hour has drawn the same 600 samples the daemon holds.
const rates = { total: [], ifs: {} };

function merge(into, samples) {
  if (!samples || !samples.length) return into;
  const have = new Map(into.map((s) => [s.t, s]));
  for (const s of samples) have.set(s.t, s);
  const out = [...have.values()].sort((a, b) => a.t - b.t);
  return out.length > SECONDS ? out.slice(out.length - SECONDS) : out;
}
function takeRates(r) {
  if (!r || !r.sampled) return;
  rates.total = merge(rates.total, r.total);
  const seen = new Set();
  for (const [name, ss] of Object.entries(r.interfaces || {})) {
    rates.ifs[name] = merge(rates.ifs[name] || [], ss);
    seen.add(name);
  }
  if (r.window === '10m0s') for (const n of Object.keys(rates.ifs)) if (!seen.has(n)) delete rates.ifs[n];
}
function latest(ss) { return ss && ss.length ? ss[ss.length - 1] : null; }

// sparkline: rx and tx bits over the ring, scaled to their shared maximum.
function spark(ss) {
  const svg = document.createElementNS(SVG, 'svg');
  svg.setAttribute('class', 'spark');
  svg.setAttribute('viewBox', '0 0 220 26');
  svg.setAttribute('preserveAspectRatio', 'none');
  if (!ss || ss.length < 2) return svg;
  let max = 1;
  for (const s of ss) max = Math.max(max, s.rxBps, s.txBps);
  const x = (i) => (i / (SECONDS - 1)) * 220;
  const y = (v) => 25 - (v / max) * 24;
  const off = SECONDS - ss.length;
  for (const [key, cls] of [['rxBps', 'rx'], ['txBps', 'tx']]) {
    const p = document.createElementNS(SVG, 'polyline');
    p.setAttribute('class', cls);
    p.setAttribute('points', ss.map((s, i) => x(off + i).toFixed(1) + ',' + y(s[key]).toFixed(1)).join(' '));
    svg.appendChild(p);
  }
  return svg;
}

// chart: the drill-in's bigger drawing, with a scale and time marks.
function chart(svg, ss, step) {
  svg.replaceChildren();
  const W = 900, H = 160, L = 64, B = 18;
  svg.setAttribute('viewBox', '0 0 ' + W + ' ' + H);
  svg.setAttribute('preserveAspectRatio', 'none');
  if (!ss || ss.length < 2) return;
  let max = 1;
  for (const s of ss) max = Math.max(max, s.rxBps, s.txBps);
  const n = ss.length;
  const x = (i) => L + (i / (n - 1)) * (W - L - 4);
  const y = (v) => (H - B) - (v / max) * (H - B - 8);
  const line = (x1, y1, x2, y2) => {
    const l = document.createElementNS(SVG, 'line');
    l.setAttribute('class', 'axis');
    l.setAttribute('x1', x1); l.setAttribute('y1', y1); l.setAttribute('x2', x2); l.setAttribute('y2', y2);
    svg.appendChild(l);
  };
  const text = (tx, ty, s, anchor) => {
    const t = document.createElementNS(SVG, 'text');
    t.setAttribute('x', tx); t.setAttribute('y', ty);
    if (anchor) t.setAttribute('text-anchor', anchor);
    t.textContent = s;
    svg.appendChild(t);
  };
  for (const f of [0, 0.5, 1]) {
    line(L, y(max * f), W - 4, y(max * f));
    text(L - 4, y(max * f) + 3, human(max * f, 'bps'), 'end');
  }
  const span = (ss[n - 1].t - ss[0].t);
  for (const f of [0, 0.25, 0.5, 0.75, 1]) {
    const i = Math.round((n - 1) * f);
    const ago = span - (ss[i].t - ss[0].t);
    text(x(i), H - 4, ago === 0 ? 'now' : '-' + duration(ago), f === 0 ? 'start' : f === 1 ? 'end' : 'middle');
  }
  for (const [key, cls] of [['rxBps', 'rx'], ['txBps', 'tx']]) {
    const p = document.createElementNS(SVG, 'polyline');
    p.setAttribute('class', cls);
    p.setAttribute('points', ss.map((s, i) => x(i).toFixed(1) + ',' + y(s[key]).toFixed(1)).join(' '));
    svg.appendChild(p);
  }
}

// ---- health ------------------------------------------------------------------

function renderStatus(st) {
  $('host').textContent = st.hostname || '';
  document.title = (st.hostname ? st.hostname + ' · ' : '') + 'Teraplane';
  $('version').textContent = 'Teraplane ' + st.version;
  kv($('health-kv'), [
    ['uptime', duration(st.uptimeSec)],
    ['config generation', st.generation],
    ['workers', st.workers],
    ['version', st.version],
  ]);
  const deg = $('degraded');
  if (st.degraded && st.degraded.length) {
    deg.hidden = false;
    deg.className = 'notice bad';
    deg.replaceChildren(el('strong', null, 'Degraded: the running state may not match the configuration.'));
    for (const d of st.degraded) deg.appendChild(el('div', null, d.time + '  ' + d.detail));
  } else deg.hidden = true;
  const conf = $('confirm');
  if (st.confirmDeadline) {
    conf.hidden = false;
    conf.textContent = 'Commit ' + st.confirmGeneration + ' awaits confirmation; it rolls back at ' + st.confirmDeadline + ' unless confirmed (teractl commit confirm).';
  } else conf.hidden = true;
}

// The features: one chip per subsystem, lit when the config enables it,
// red when it is enabled but not healthy.
const FEATURES = [
  ['BGP', '/v1/state/bgp', (s) => s.enabled, (s) => s.neighbors && s.neighbors.some((n) => n.sessionState !== 'ESTABLISHED')],
  ['BMP', '/v1/state/bmp', (s) => s.configured, (s) => s.configured && !s.connected],
  ['flows', '/v1/state/flows?limit=1', (s) => s.enabled, (s) => s.enabled && s.full],
  ['flow export', '/v1/state/flows?limit=1', (s) => s.export && s.export.enabled, (s) => s.export && (s.export.collectors || []).some((c) => c.failing)],
  ['DPI', '/v1/state/dpi', (s) => s.enabled, () => false],
  ['geo-IP', '/v1/state/geoip', (s) => s.enabled, () => false],
  ['NAT', '/v1/state/nat', (s) => s.enabled, (s) => s.enabled && s.exhausted],
  ['ACL', '/v1/state/acl', (s) => s.enabled, () => false],
  ['load balancer', '/v1/state/lb', (s) => s.enabled, () => false],
  ['MPLS', '/v1/state/mpls', (s) => s.enabled, () => false],
  ['WireGuard', '/v1/state/wireguard', (s) => s.interfaces && s.interfaces.length > 0, (s) => s.interfaces && s.interfaces.some((i) => i.lastError)],
  ['Tailscale', '/v1/state/tailscale', (s) => s.interfaces && s.interfaces.length > 0, () => false],
  ['linux-cp', '/v1/state/linux-cp', (s) => s.enabled, (s) => s.enabled && s.pairs && s.pairs.some((p) => !p.up)],
  ['intent forwarding', '/v1/state/forwarding', (s) => s.enabled, () => false],
  ['kubernetes', '/v1/state/k8s', (s) => s.enabled, (s) => s.enabled && !s.connected],
];

async function refreshFeatures() {
  const paths = [...new Set(FEATURES.map((f) => f[1]))];
  const results = await Promise.allSettled(paths.map(api));
  const byPath = {};
  paths.forEach((p, i) => { byPath[p] = results[i].status === 'fulfilled' ? results[i].value : null; });
  const chips = $('features');
  chips.replaceChildren();
  for (const [name, path, on, bad] of FEATURES) {
    const s = byPath[path];
    const c = el('span', 'chip', name);
    if (s && on(s)) {
      c.classList.add('on');
      if (bad(s)) { c.classList.add('bad'); c.title = 'enabled, but not healthy: see the section below'; }
    } else c.title = 'not configured';
    chips.appendChild(c);
  }
  renderLCP(byPath['/v1/state/linux-cp']);
}

// ---- interfaces --------------------------------------------------------------

let interfaces = [];
let selected = null;

function linkText(i) {
  if (i.inactive) return ['inactive', 'bad'];
  switch (i.driver) {
    case 'memif': return i.memifConnected ? ['connected', 'good'] : ['waiting', 'bad'];
    case 'vhostuser': return i.vhostConnected ? ['connected', 'good'] : ['waiting', 'bad'];
    case 'dpdk':
      if (i.dpdkLinkUnknown) return ['unknown', ''];
      return i.dpdkLinkUp ? [i.dpdkSpeedMbps ? human(i.dpdkSpeedMbps * 1e6, 'bps').replace(' ', '') : 'up', 'good'] : ['down', 'bad'];
    default: return ['', ''];
  }
}
function drops(i) { return (i.rxNicDrops || 0) + (i.rxKernelDrops || 0) + (i.txDrops || 0); }

function renderInterfaces() {
  const rows = [];
  const byName = [...interfaces].sort((a, b) => a.name.localeCompare(b.name));
  const total = latest(rates.total);
  $('totals').replaceChildren();
  if (total) {
    for (const [k, v] of [['rx', human(total.rxBps, 'bps') + ' · ' + human(total.rxPps, 'pps')],
                          ['tx', human(total.txBps, 'bps') + ' · ' + human(total.txPps, 'pps')],
                          ['drops', human(total.dropPps, 'pps')]]) {
      const d = el('div');
      d.appendChild(el('span', 'k', k + ' (all ports)'));
      d.appendChild(el('span', 'v', v));
      $('totals').appendChild(d);
    }
  }
  for (const i of byName) {
    const tr = el('tr', 'click' + (i.name.includes('.') ? ' sub' : '') + (i.name === selected ? ' selected' : ''));
    tr.dataset.name = i.name;
    const now = latest(rates.ifs[i.name]);
    const [lt, lc] = linkText(i);
    tr.appendChild(td(i.name, 'mono'));
    tr.appendChild(td(i.driver));
    const dead = i.failedQueues ? 'queue failed' : '';
    tr.appendChild(td([lt, dead].filter(Boolean).join(', '), dead ? 'bad' : lc));
    tr.appendChild(td(i.mtu, 'num'));
    tr.appendChild(td(now ? human(now.rxBps, 'bps') + '  ' + human(now.rxPps, 'pps') : '—', 'num'));
    tr.appendChild(td(now ? human(now.txBps, 'bps') + '  ' + human(now.txPps, 'pps') : '—', 'num'));
    const d = drops(i);
    tr.appendChild(td(d ? count(d) : '0', 'num' + (d ? ' bad' : '')));
    const sc = td('', 'spark');
    sc.appendChild(spark(rates.ifs[i.name]));
    tr.appendChild(sc);
    tr.addEventListener('click', () => select(i.name === selected ? null : i.name));
    rows.push(tr);
  }
  fill(tbody('if-table'), rows, 'no interfaces configured');
}

async function select(name) {
  selected = name;
  const panel = $('if-detail');
  if (!name) { panel.hidden = true; renderInterfaces(); return; }
  panel.hidden = false;
  $('if-detail-name').textContent = name;
  renderInterfaces();
  await renderDetail();
  panel.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
}

async function renderDetail() {
  if (!selected) return;
  const i = interfaces.find((x) => x.name === selected);
  if (!i) { select(null); return; }
  let day = null;
  try { day = await api('/v1/rates?window=24h&interface=' + encodeURIComponent(selected)); } catch (e) { /* drawn from the ring below */ }
  const minutes = day && day.interfaces && day.interfaces[selected] ? day.interfaces[selected] : [];
  if (minutes.length >= 2) {
    chart($('if-chart'), minutes, 60);
    $('if-chart-note').textContent = 'last ' + duration(minutes[minutes.length - 1].t - minutes[0].t) + ' at one-minute means; blue rx, amber tx';
  } else {
    chart($('if-chart'), rates.ifs[selected], 1);
    $('if-chart-note').textContent = 'last ten minutes at one-second resolution (the day view fills after the first full minute); blue rx, amber tx';
  }
  const pairs = [
    ['driver', i.driver], ['mac', i.mac], ['mtu', i.mtu], ['queues', i.queues], ['table', i.table],
    ['addresses', (i.addresses || []).join(', ')], ['vlans', (i.vlans || []).join(', ')], ['stacked vlans', (i.stackedVlans || []).join(', ')], ['bridge', i.bridge],
    ['rx packets', count(i.rxPackets)], ['rx bytes', bytes(i.rxBytes)],
    ['tx packets', count(i.txPackets)], ['tx bytes', bytes(i.txBytes)],
    ['rx nic drops', i.rxNicDrops ? count(i.rxNicDrops) : null, 'bad'],
    ['rx kernel drops', i.rxKernelDrops ? count(i.rxKernelDrops) : null, 'bad'],
    ['tx drops', i.txDrops ? count(i.txDrops) : null, 'bad'],
    ['rx oversize', i.rxOversize ? count(i.rxOversize) : null, 'bad'],
    ['tx oversize', i.txOversize ? count(i.txOversize) : null, 'bad'],
    ['failed queues', i.failedQueues ? `${count(i.failedQueues)} (${i.queueError})` : null, 'bad'],
    ['peer memory faults', i.peerMemoryFaults ? count(i.peerMemoryFaults) : null, 'bad'],
    ['tx last error', i.txLastError, 'bad'],
    ['memif socket', i.memifSocket], ['vhost socket', i.vhostSocket], ['guest mtu', i.vhostGuestMTU],
    ['dpdk device', i.dpdkDevice], ['dpdk driver', i.dpdkDriver],
    ['link speed', i.dpdkSpeedMbps ? human(i.dpdkSpeedMbps * 1e6, 'bps') : null],
  ];
  if (i.xsk) {
    for (const [k, v] of Object.entries(i.xsk)) {
      if (typeof v === 'number' && v) pairs.push(['xsk ' + k.replace(/([A-Z])/g, ' $1').toLowerCase(), count(v), /drop|invalid|full|empty/i.test(k) && !/txRingEmpty/.test(k) ? 'bad' : '']);
      else if (typeof v === 'string' && v) pairs.push(['xsk ' + k, v]);
    }
  }
  if (i.gso) for (const [k, v] of Object.entries(i.gso)) if (v) pairs.push(['gso ' + k.replace(/([A-Z])/g, ' $1').toLowerCase(), count(v)]);
  const subs = interfaces.filter((x) => x.name.startsWith(selected + '.')).map((x) => x.name);
  if (subs.length) pairs.push(['sub-interfaces', subs.join(', ')]);
  kv($('if-detail-kv'), pairs);
}

// ---- routing -----------------------------------------------------------------

function renderBGP(b) {
  const rows = [];
  if (b && b.enabled) {
    for (const n of b.neighbors || []) {
      const tr = el('tr');
      tr.appendChild(td(n.address, 'mono'));
      tr.appendChild(td(n.peerAS));
      tr.appendChild(td(n.table || 'main'));
      const est = n.sessionState === 'ESTABLISHED';
      tr.appendChild(td(n.sessionState.toLowerCase() + (n.shutdownReason ? ' (' + n.shutdownReason + ')' : ''), est ? 'state-established' : 'state-other'));
      tr.appendChild(td(est ? duration(n.uptimeSecs) : ''));
      tr.appendChild(td(count(n.received), 'num'));
      tr.appendChild(td(count(n.accepted), 'num'));
      rows.push(tr);
    }
  }
  fill(tbody('bgp-table'), rows, b && b.enabled ? 'no neighbors configured' : 'BGP is not configured');
  $('bgp-note').textContent = b && b.enabled ? 'local AS ' + b.localAS + ', router-id ' + b.routerID : '';
}

function renderTables(ts) {
  const rows = [];
  for (const t of ts || []) {
    const tr = el('tr');
    tr.appendChild(td(t.name, 'mono'));
    tr.appendChild(td(count(t.routes), 'num'));
    tr.appendChild(td((t.interfaces || []).join(', ')));
    rows.push(tr);
  }
  fill(tbody('tables-table'), rows, 'no tables');
}

function renderLCP(l) {
  const rows = [];
  if (l && l.enabled) {
    for (const p of l.pairs || []) {
      const tr = el('tr');
      tr.appendChild(td(p.interface, 'mono'));
      tr.appendChild(td(p.hostIf + (p.up ? '' : ' (down)'), p.up ? 'mono' : 'mono bad'));
      tr.appendChild(td(p.table || 'main'));
      tr.appendChild(td(count(p.routes), 'num'));
      tr.appendChild(td(count(p.neighbors), 'num'));
      rows.push(tr);
    }
  }
  fill(tbody('lcp-table'), rows, l && l.enabled ? 'no pairs' : 'linux-cp is not configured');
}

// ---- traffic -----------------------------------------------------------------

function renderFlows(f) {
  if (!f || !f.enabled) {
    kv($('flow-kv'), [['flow tracking', 'not configured (system flows { enable; })']]);
    fill(tbody('flows-table'), [], 'flow tracking is off');
    $('flows-note').textContent = '';
    renderExport(null);
    return;
  }
  kv($('flow-kv'), [
    ['active flows', count(f.active) + ' of ' + count(f.capacity)],
    ['tcp / udp / icmp', f.tcp + ' / ' + f.udp + ' / ' + f.icmp],
    ['ipv4 / ipv6', f.v4Active + ' / ' + f.v6Active],
    ['created', count(f.created)], ['expired', count(f.expired)],
    ['table full', f.tableFull ? count(f.tableFull) + ' refused' : '0', f.full ? 'bad' : ''],
  ]);
  const flows = (f.flows || []).slice().sort((a, b) => b.bytes - a.bytes).slice(0, 20);
  const rows = flows.map((fl) => {
    const tr = el('tr');
    tr.appendChild(td(fl.proto));
    tr.appendChild(td(fl.source, 'mono'));
    tr.appendChild(td(fl.dest, 'mono'));
    tr.appendChild(td(fl.state));
    tr.appendChild(td(fl.application || (fl.appState === 'classifying' ? '…' : '')));
    tr.appendChild(td(bytes(fl.bytes), 'num'));
    tr.appendChild(td(duration(fl.ageSec), 'num'));
    return tr;
  });
  fill(tbody('flows-table'), rows, 'no flows');
  $('flows-note').textContent = f.matched > f.returned
    ? 'the busiest of a ' + f.returned + '-flow sample of ' + count(f.matched) + ' (teractl show flows for a filtered list)'
    : '';
  renderExport(f.export);
}

function renderApps(a) {
  const rows = [];
  if (a && a.enabled) {
    const apps = (a.applications || []).slice(0, 15);
    const max = apps.length ? apps[0].bytes : 1;
    for (const x of apps) {
      const tr = el('tr');
      tr.appendChild(td(x.name));
      tr.appendChild(td(count(x.flows), 'num'));
      tr.appendChild(td(bytes(x.bytes), 'num'));
      const b = td('', 'bar'); b.appendChild(bar(x.bytes / max)); tr.appendChild(b);
      rows.push(tr);
    }
    $('apps-note').textContent = 'classifying ' + a.classifying.flows + ', unknown ' + a.unknown.flows + ' flows';
  } else $('apps-note').textContent = '';
  fill(tbody('apps-table'), rows, a && a.enabled ? 'nothing classified yet' : 'DPI is not configured (system dpi { enable; })');
}

function renderGeo(t) {
  const rows = [];
  if (t && t.enabled) {
    const bs = (t.buckets || []).slice(0, 10);
    const max = bs.length ? Math.max(...bs.map((b) => b.bytes)) : 1;
    for (const x of bs) {
      const tr = el('tr');
      tr.appendChild(td(x.country || ('AS' + x.asn)));
      tr.appendChild(td(count(x.flows), 'num'));
      tr.appendChild(td(bytes(x.bytes), 'num'));
      const b = td('', 'bar'); b.appendChild(bar(x.bytes / max)); tr.appendChild(b);
      rows.push(tr);
    }
  }
  fill(tbody('geo-table'), rows, t && t.enabled ? 'no traffic yet' : 'needs flow tracking and a geo database (system geoip)');
}

function renderNAT(n) {
  if (!n || !n.enabled) {
    kv($('nat-kv'), [['NAT', 'not configured']]);
    fill(tbody('nat-table'), [], 'no pools');
    return;
  }
  kv($('nat-kv'), [
    ['sessions', count(n.sessActive || 0)], ['subscribers', count(n.subscribers || 0)],
    ['snat', count(n.snat)], ['dnat', count(n.dnat)],
    ['out of ports', n.outOfPorts ? count(n.outOfPorts) : '0', n.exhausted ? 'bad' : ''],
    ['fragment drops', n.fragDrops ? count(n.fragDrops) : null, 'bad'],
  ]);
  const rows = [];
  for (const p of (n.sessions && n.sessions.pools) || []) {
    const tr = el('tr');
    tr.appendChild(td(p.address, 'mono'));
    tr.appendChild(td(count(p.portsUsed), 'num'));
    tr.appendChild(td(count(p.portsFree), 'num'));
    const b = td('', 'bar'); b.appendChild(bar(p.util, p.util > 0.9)); tr.appendChild(b);
    rows.push(tr);
  }
  fill(tbody('nat-table'), rows, 'no PAT pools');
  const refused = (n.failures || []).filter((f) => f.count).length; // the table has every reason
  $('nat-note').textContent = refused ? 'sessions or PCP mappings refused for ' + refused + ' reason(s): teractl show nat errors' : '';
}

function renderExport(e) {
  const rows = [];
  if (e && e.enabled) {
    for (const c of e.collectors || []) {
      const tr = el('tr');
      tr.appendChild(td(c.address, 'mono'));
      tr.appendChild(td(c.format));
      tr.appendChild(td(count(c.messages), 'num'));
      tr.appendChild(td(count(c.sendFails), 'num' + (c.failing ? ' bad' : '')));
      tr.appendChild(td(c.lastError || '', c.failing ? 'bad' : 'muted'));
      rows.push(tr);
    }
    $('export-note').textContent = count(e.exported) + ' records exported (' + count(e.interim) + ' interim), ' +
      (e.dropped ? count(e.dropped) + ' lost to a full buffer, ' : '') + 'active-timeout ' + e.activeTimeout + 's';
  } else $('export-note').textContent = '';
  fill(tbody('export-table'), rows, e && e.enabled ? 'no collectors' : 'flow export is not configured (system flows { export { collector …; } })');
}

// ---- events ------------------------------------------------------------------

const EVENT_TYPES = ['commit', 'auto-rollback', 'confirm', 'degraded', 'bgp-neighbor', 'link', 'flow-table', 'export-collector', 'nat-pool'];

function describe(type, d) {
  switch (type) {
    case 'commit': return ['generation ' + d.generation + ', ' + (d.changes || []).length + ' change(s)' + (d.comment ? ': ' + d.comment : ''), ''];
    case 'auto-rollback': return ['rolled back to generation ' + d.generation, 'bad'];
    case 'confirm': return ['pending commit confirmed', 'good'];
    case 'degraded': return [d.detail, 'bad'];
    case 'bgp-neighbor': return [d.address + ' AS' + d.peerAS + ': ' + d.from + ' → ' + d.to, d.to === 'ESTABLISHED' ? 'good' : 'bad'];
    case 'link': return [d.interface + ' (' + d.driver + ') ' + (d.up ? 'up' : 'down'), d.up ? 'good' : 'bad'];
    case 'flow-table': return [d.full ? 'flow table full: new flows refused (' + d.active + ' of ' + d.capacity + ')' : 'flow table recovered', d.full ? 'bad' : 'good'];
    case 'export-collector': return [d.address + ' (' + d.format + ') ' + (d.failing ? 'sends failing: ' + d.lastError : 'recovered'), d.failing ? 'bad' : 'good'];
    case 'nat-pool': return [d.exhausted ? 'NAT out of ports, in the pool or for a subscriber (' + d.outOfPorts + ' drops)' : 'NAT out of ports: recovered', d.exhausted ? 'bad' : 'good'];
    default: return [JSON.stringify(d), ''];
  }
}

function addEvent(ev) {
  // The wire carries the whole event: {id, type, time, data}.
  let env = {};
  try { env = JSON.parse(ev.data); } catch (e) { /* an empty payload */ }
  const [text, cls] = describe(ev.type, env.data || {});
  const li = el('li', cls);
  li.appendChild(el('span', 't', (env.time || new Date().toISOString()).replace('T', ' ').replace(/Z$/, '').slice(0, 19)));
  li.appendChild(el('span', 'ty', ev.type));
  li.appendChild(el('span', null, text));
  const list = $('event-list');
  const placeholder = list.querySelector('.placeholder');
  if (placeholder) placeholder.remove();
  list.prepend(li);
  while (list.children.length > 200) list.lastChild.remove();
}

function connectEvents() {
  $('event-list').appendChild(el('li', 'placeholder muted', 'no events since the daemon started; commits, BGP session changes, link changes, a full flow table, a failing collector and an exhausted NAT pool appear here'));
  const es = new EventSource('/api/v1/events');
  for (const t of EVENT_TYPES) {
    es.addEventListener(t, (ev) => {
      addEvent(ev);
      if (t === 'commit' || t === 'auto-rollback') onCommit();
    });
  }
  es.onopen = () => setConn('ok', 'live');
  es.onerror = () => setConn('bad', 'reconnecting');
}

// ---- polling -----------------------------------------------------------------

async function onCommit() {
  const [cfg, tables] = await Promise.allSettled([api('/v1/config'), api('/v1/state/tables')]);
  if (cfg.status === 'fulfilled') {
    $('config-gen').textContent = cfg.value.generation;
    $('config-text').textContent = cfg.value.text;
  }
  if (tables.status === 'fulfilled') renderTables(tables.value);
  await refreshFeatures();
}

let firstRates = true;
async function fast() {
  const [st, ifs, rs, bgp] = await Promise.all([
    api('/v1/status'), api('/v1/state/interfaces'),
    api('/v1/rates?window=' + (firstRates ? '10m' : '5s')), api('/v1/state/bgp'),
  ]);
  firstRates = false;
  renderStatus(st);
  interfaces = ifs || [];
  takeRates(rs);
  renderInterfaces();
  if (selected) renderDetail();
  renderBGP(bgp);
}

async function slow() {
  const [flows, apps, geo, nat] = await Promise.allSettled([
    api('/v1/state/flows?limit=500'), api('/v1/state/applications'), api('/v1/state/traffic'), api('/v1/state/nat'),
  ]);
  renderFlows(flows.status === 'fulfilled' ? flows.value : null);
  renderApps(apps.status === 'fulfilled' ? apps.value : null);
  renderGeo(geo.status === 'fulfilled' ? geo.value : null);
  renderNAT(nat.status === 'fulfilled' ? nat.value : null);
}

function loop(fn, ms) {
  let busy = false;
  const tick = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try { await fn(); } catch (e) { setConn('bad', 'error: ' + e.message); }
    busy = false;
  };
  tick();
  setInterval(tick, ms);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) tick(); });
}

$('if-detail-close').addEventListener('click', () => select(null));
loop(fast, 2000);
loop(slow, 5000);
onCommit();
connectEvents();
