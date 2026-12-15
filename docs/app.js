/* AU Cyber Incident Tracker: front end.
   Loads data/incidents.json, applies filters, draws every panel from the
   filtered incidents, and lets any chart element drill down by adding a filter.
   No libraries: plain DOM. */
(function () {
  'use strict';

  // ---------------------------------------------------------------- helpers
  const $ = (s, r = document) => r.querySelector(s);
  const esc = (s) => String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const DOW = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
  const fmtDate = (iso) => { if (!iso) return 'Date unknown'; const [y, m, d] = iso.slice(0, 10).split('-'); return `${+d} ${MONTHS[+m - 1]} ${y}`; };
  const shortDate = (iso) => { const [, m, d] = iso.split('-'); return `${+d} ${MONTHS[+m - 1]}`; };
  const fmtNum = (n) => n >= 1e6 ? (n / 1e6).toFixed(n >= 1e7 ? 0 : 1).replace(/\.0$/, '') + 'M' : n >= 1e3 ? Math.round(n / 1e3) + 'K' : String(n);
  const pct = (a, b) => b ? Math.round((a / b) * 100) + '%' : '0%';
  const isoLocal = (d) => `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`;
  const addDays = (iso, n) => { const d = new Date(iso + 'T00:00:00'); d.setDate(d.getDate() + n); return isoLocal(d); };
  const dayOf = (i) => (i.disclosed_date || i.first_seen || '').slice(0, 10);
  const weekday = (iso) => (new Date(iso + 'T00:00:00').getDay() + 6) % 7; // Mon = 0
  const median = (xs) => { if (!xs.length) return null; const s = [...xs].sort((a, b) => a - b); const m = s.length >> 1; return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2; };
  const DATA_LABELS = { name: 'Names', contact: 'Contact details', dob: 'Dates of birth', address: 'Home addresses', financial: 'Financial / card', health: 'Health', id_documents: 'ID documents', credentials: 'Passwords / logins', employment: 'Employment', other: 'Other' };
  const isKit = (i) => i.data_types.includes('dob') && i.data_types.includes('address');

  // ---------------------------------------------------------------- state
  let ALL = [], META = {};
  const F = { from: '', to: '', sector: '', type: '', q: '', primary: false, state: null, dataType: null, gov: null,
    actor: null, dow: null, day: null, org: null, taken: null, supplier: null, asx: false, kit: false };
  const CHIP_LABELS = { state: 'State', dataType: 'Leaked', gov: 'Government', actor: 'Actor', dow: 'Weekday', day: 'Day',
    org: 'Organisation', taken: 'Outcome', supplier: 'Supplier', asx: 'ASX-listed', kit: 'Identity kit', sector: 'Sector', type: 'Type', primary: 'Primary source' };
  let showAll = 40;

  function matches(i) {
    const d = dayOf(i);
    if (F.from && d < F.from) return false;
    if (F.to && d > F.to) return false;
    if (F.sector && i.sector !== F.sector) return false;
    if (F.type && !i.attack_types.includes(F.type)) return false;
    if (F.primary && !i.sources.some((s) => s.primary)) return false;
    if (F.state && i.state !== F.state) return false;
    if (F.dataType && !i.data_types.includes(F.dataType)) return false;
    if (F.gov && i.government_level !== F.gov) return false;
    if (F.actor && !i.threat_actors.includes(F.actor)) return false;
    if (F.dow !== null && weekday(d) !== F.dow) return false;
    if (F.day && d !== F.day) return false;
    if (F.org && i.id !== F.org) return false;
    if (F.taken && takenKey(i) !== F.taken) return false;
    if (F.supplier && !(F.supplier === '*' ? suppliersOf(i).length : suppliersOf(i).some((s) => s.toLowerCase() === F.supplier.toLowerCase()))) return false;
    if (F.asx && i.asx_listed !== true) return false;
    if (F.kit && !isKit(i)) return false;
    if (F.q) {
      const hay = [i.organisation, i.parent_organisation, i.summary, i.sector, i.state, ...i.third_parties, ...i.threat_actors,
        ...i.attack_types, ...i.data_types.map((t) => DATA_LABELS[t]), ...i.related_organisations].join(' ').toLowerCase();
      if (!F.q.toLowerCase().split(/\s+/).every((w) => hay.includes(w))) return false;
    }
    return true;
  }
  const takenKey = (i) => i.data_confirmed_taken === true ? 'taken' : i.data_confirmed_taken === false ? 'not' : 'unknown';

  function setFilter(key, value) {
    F[key] = F[key] === value ? (typeof value === 'boolean' ? false : null) : value; // click again to clear
    showAll = 40;
    render();
  }

  // ---------------------------------------------------------------- chart pieces
  function hbars(rows, key, opts = {}) {
    if (!rows.length) return '<p class="empty">Nothing in this view.</p>';
    const max = Math.max(...rows.map((r) => r.value), 1);
    return '<div class="hbars">' + rows.map((r) => `
      <button type="button" class="bar-row${F[key] === r.key ? ' on' : ''}" data-f="${key}" data-v="${esc(r.key)}"
        data-tip="${esc(r.tip || `${r.label}: ${r.value}`)}" aria-label="${esc(r.label)}: ${r.value}. ${key === '_open' ? 'Open its timeline' : 'Filter to these'}">
        <span class="lab">${esc(r.label)}</span><span class="track"><span class="fill${r.alt ? ' alt' : ''}" style="display:block;width:${(r.value / max) * 100}%"></span></span>
        <span class="val">${esc(r.display || r.value)}</span></button>`).join('') + '</div>' + (opts.note ? `<p class="note">${opts.note}</p>` : '');
  }

  const LAST = new Set(['Other', 'other', 'Unknown']);
  function countBy(list, fn) {
    const m = new Map();
    list.forEach((i) => [].concat(fn(i)).filter((k) => k != null && k !== '').forEach((k) => m.set(k, (m.get(k) || 0) + 1)));
    // Biggest first, but Other / Unknown always sit at the bottom.
    return [...m.entries()].sort((a, b) => (LAST.has(a[0]) - LAST.has(b[0])) || b[1] - a[1]);
  }

  function vbars(items, key, axis) {
    const max = Math.max(...items.map((b) => b.n), 1);
    return `<div class="scroll-x"><div class="vbars${items.length > 9 ? ' many' : ''}" style="--bars:${items.length}">${items.map((b) => `
      <button type="button" class="vbar${b.hot ? ' hot' : ''}${F[key] === b.key ? ' on' : ''}" data-f="${key}" data-v="${esc(b.key)}"
        data-tip="${esc(b.tip)}" aria-label="${esc(b.tip)}. Filter to these">
        <span class="n">${b.n || ''}</span><span class="col" style="height:${(b.n / max) * 82}%"></span></button>`).join('')}</div>
      <div class="axis${items.length > 9 ? ' many' : ''}" style="--bars:${items.length}">${axis.map((a) => `<span>${esc(a)}</span>`).join('')}</div></div>`;
  }

  // ---------------------------------------------------------------- panels
  const P = {};

  P.kpis = (L) => {
    const recs = L.reduce((s, i) => s + (i.records_affected || 0), 0);
    const viaSupplier = L.filter((i) => suppliersOf(i).length).length;
    const tiles = [
      { v: L.length, l: 'incidents in view', act: null },
      { v: fmtNum(recs), l: 'records exposed (at least)', act: null },
      { v: viaSupplier ? pct(viaSupplier, L.length) : 0, l: `via a supplier (${viaSupplier})`, act: ['supplier', '*'] },
      { v: L.filter((i) => i.data_confirmed_taken === true).length, l: 'data confirmed taken', act: ['taken', 'taken'] },
      { v: L.filter((i) => i.sources.some((s) => s.primary)).length, l: 'backed by a primary source', act: ['primary', true] },
      { v: L.filter((i) => i.asx_listed === true).length, l: 'ASX-listed victims', act: ['asx', true] },
    ];
    tiles.forEach((t) => { if (t.act && (t.v === 0 || t.v === '0%')) { t.none = true; t.act = null; } });
    $('#kpis').innerHTML = tiles.map((t) => t.none
      ? `<div class="kpi" style="cursor:default"><span class="v none">None yet</span><span class="l">${esc(t.l.replace(/ \(0\)$/, ''))} in this view</span></div>`
      : t.act
      ? `<button type="button" class="kpi" data-f="${t.act[0]}" data-v="${esc(String(t.act[1]))}" aria-label="${esc(t.v + ' ' + t.l)}. Filter to these"><span class="v">${esc(t.v)}</span><span class="l">${esc(t.l)}</span></button>`
      : `<div class="kpi" style="cursor:default"><span class="v">${esc(t.v)}</span><span class="l">${esc(t.l)}</span></div>`).join('');
  };

  P.timeline = (L) => {
    const from = F.from || (L.length ? dayOf(L[L.length - 1]) : isoLocal(new Date()));
    const to = F.to || isoLocal(new Date());
    const days = [];
    for (let d = from; d <= to && days.length < 400; d = addDays(d, 1)) days.push(d);
    const counts = new Map(countBy(L, dayOf));
    if (days.length <= 60) {
      const max = Math.max(...days.map((d) => counts.get(d) || 0));
      const items = days.map((d) => ({ key: d, n: counts.get(d) || 0, hot: max >= 5 && (counts.get(d) || 0) === max, tip: `${fmtDate(d)}: ${counts.get(d) || 0} disclosed` }));
      return vbars(items, 'day', [shortDate(days[0]), shortDate(days[days.length >> 1]), shortDate(days[days.length - 1])]);
    }
    // Long ranges: weekly bars (clicking narrows the date range to that week).
    const weeks = [];
    for (let i = 0; i < days.length; i += 7) {
      const wk = days.slice(i, i + 7);
      weeks.push({ key: wk[0] + '|' + wk[wk.length - 1], n: wk.reduce((s, d) => s + (counts.get(d) || 0), 0), tip: `Week of ${fmtDate(wk[0])}` });
    }
    weeks.forEach((w) => (w.tip += `: ${w.n} disclosed`));
    return vbars(weeks, 'week', [shortDate(days[0]), shortDate(days[days.length - 1])]) + '<p class="note">Weekly bars. Click one to zoom in.</p>';
  };

  P.map = (L) => {
    const POS = { NT: [2, 1], QLD: [3, 1], WA: [1, 2], SA: [2, 2], NSW: [3, 2], ACT: [4, 2], VIC: [3, 3], TAS: [3, 4], National: [1, 4], Unknown: [2, 4] };
    const counts = new Map(countBy(L, (i) => i.state));
    const max = Math.max(...counts.values(), 1);
    const dark = document.documentElement.dataset.theme === 'xmas';
    return `<div class="tiles">${Object.entries(POS).filter(([st]) => st !== 'Unknown' || counts.get(st)).map(([st, [c, r]]) => {
      const n = counts.get(st) || 0;
      const step = n ? Math.max(1, Math.ceil((n / max) * 5)) : 0;
      const fg = dark ? (step >= 4 ? '#0e1712' : 'var(--ink)') : (step >= 3 ? '#fff' : 'var(--ink)');
      return `<button type="button" class="tile${n ? '' : ' zero'}${F.state === st ? ' on' : ''}" data-f="state" data-v="${st}" style="grid-column:${c};grid-row:${r};background:var(--ramp-${step});color:${fg}"
        data-tip="${st}: ${n} incidents" aria-label="${st}: ${n} incidents. Filter to these">${st === 'National' ? 'Nat.' : st}<small>${n}</small></button>`;
    }).join('')}</div><p class="note">National = nationwide brands. Darker = more incidents.</p>`;
  };

  P.biggest = (L) => {
    const top = L.filter((i) => i.records_affected).sort((a, b) => b.records_affected - a.records_affected).slice(0, 5);
    if (!top.length) return '<p class="empty">No record counts reported in this view.</p>';
    const pop = (META.population && META.population.value) || 0;
    const total = L.reduce((s, i) => s + (i.records_affected || 0), 0);
    return hbars(top.map((i) => ({ key: i.id, label: i.organisation, value: i.records_affected, display: fmtNum(i.records_affected),
      tip: `${i.organisation}: ${i.records_affected.toLocaleString('en-AU')} records${pop ? `, ${((i.records_affected / pop) * 100).toFixed(1)}% of the population` : ''}` })), '_open',
      { note: pop ? `All records in view equal ${((total / pop) * 100).toFixed(0)}% of Australia's population. Counts are records, not unique people.` : '' });
  };

  P.leaked = (L) => {
    const rows = countBy(L, (i) => i.data_types).map(([k, n]) => ({ key: k, label: DATA_LABELS[k] || k, value: n, alt: ['dob', 'address'].includes(k) }));
    const kit = L.filter(isKit).length;
    return `<button type="button" class="kpi" data-f="kit" data-v="true" style="width:100%;margin-bottom:10px" aria-label="${kit} incidents exposed an identity kit. Filter to these">
      <span class="v">${kit}</span><span class="l">“identity kit” incidents: date of birth + home address exposed together</span></button>` + hbars(rows, 'dataType');
  };

  P.stolen = (L) => {
    const parts = [['taken', 'Data confirmed taken', 'var(--hot)'], ['not', 'Disrupted, no data taken', 'var(--accent)'], ['unknown', 'Not yet known', 'var(--neutral)']]
      .map(([k, l, c]) => ({ k, l, c, n: L.filter((i) => takenKey(i) === k).length }));
    const tot = L.length || 1;
    // The bar is a picture; the legend rows below are the (full-size) tap targets.
    return `<div class="stack" aria-hidden="true">${parts.filter((p) => p.n).map((p) =>
      `<span style="flex:${p.n};background:${p.c}" data-tip="${p.l}: ${p.n}"></span>`).join('')}</div>
      <div class="legend">${parts.map((p) => `<button type="button" data-f="taken" data-v="${p.k}"><span class="sw" style="background:${p.c}"></span>${p.l}: <b>${p.n}</b> (${pct(p.n, tot)})</button>`).join('')}</div>`;
  };

  P.sector = (L) => hbars(countBy(L, (i) => i.sector).map(([k, n]) => ({ key: k, label: k, value: n })), 'sector');
  P.type = (L) => hbars(countBy(L, (i) => i.attack_types).map(([k, n]) => ({ key: k, label: k, value: n, alt: k === 'Third party' })), 'type');

  P.gov = (L) => {
    const rows = ['Federal', 'State', 'Local'].map((k) => ({ key: k, label: k === 'Local' ? 'Local councils' : k, value: L.filter((i) => i.government_level === k).length }));
    return rows.some((r) => r.value) ? hbars(rows, 'gov') : '<p class="empty">No government bodies in this view.</p>';
  };

  P.actors = (L) => {
    const actors = countBy(L, (i) => i.threat_actors);
    const forSale = L.filter((i) => i.data_for_sale).length;
    const ransom = L.filter((i) => i.ransom_demands.length);
    let out = `<p class="big">${forSale}</p><p class="note" style="margin-top:4px">incidents with stolen data reported for sale or leaked</p>`;
    out += actors.length ? '<ul class="rank" style="margin-top:12px">' + actors.map(([a, n]) => {
      const inc = L.find((i) => i.threat_actors.includes(a));
      return `<li><button type="button" data-f="actor" data-v="${esc(a)}"><span>${esc(a)}</span><span class="muted">${n}</span>
        <span class="sub">${esc(inc.organisation)}${inc.ransom_demands[0] ? ': ' + esc(inc.ransom_demands[0]) : ''}</span></button></li>`;
    }).join('') + '</ul>' : '<p class="empty" style="margin-top:12px">No groups named in this view.</p>';
    if (ransom.length) out += `<p class="note">${ransom.length} with a ransom or leak demand reported.</p>`;
    return out;
  };

  P.asx = (L) => {
    const listed = L.filter((i) => i.asx_listed === true);
    if (!listed.length) return '<p class="empty">No ASX-listed companies in this view.</p>';
    return `<button type="button" class="kpi" data-f="asx" data-v="true" style="width:100%" aria-label="${listed.length} ASX-listed victims. Filter to these">
      <span class="v">${listed.length}</span><span class="l">${pct(listed.length, L.length)} of incidents hit an ASX-listed company</span></button>
      <p class="note">${listed.slice(0, 8).map((i) => esc(i.organisation)).join(', ')}${listed.length > 8 ? '…' : ''}</p>`;
  };

  P.lag = (L) => {
    const lags = L.filter((i) => i.detected_date && i.disclosed_date)
      .map((i) => Math.round((new Date(i.disclosed_date) - new Date(i.detected_date)) / 864e5)).filter((d) => d >= 0);
    if (!lags.length) return '<p class="empty">No incidents in view report both a detection and a disclosure date.</p>';
    const buckets = [['Same / next day', 0, 1], ['2 to 3 days', 2, 3], ['4 to 7 days', 4, 7], ['8 to 14 days', 8, 14], ['15+ days', 15, 1e9]]
      .map(([l, a, b]) => ({ key: l, label: l, value: lags.filter((d) => d >= a && d <= b).length }));
    return `<p class="big">${median(lags)} days</p><p class="note" style="margin-top:4px">median from detection to public disclosure (${lags.length} incidents report both dates)</p>`
      + '<div style="margin-top:12px">' + hbars(buckets, '_lag').replace(/data-f="_lag"/g, 'data-f="" disabled') + '</div>';
  };

  P.dow = (L) => {
    const c = DOW.map((_, k) => L.filter((i) => dayOf(i) && weekday(dayOf(i)) === k).length);
    const max = Math.max(...c);
    return vbars(c.map((n, k) => ({ key: k, n, hot: n && n === max, tip: `${DOW[k]}: ${n} disclosed` })), 'dow', DOW);
  };

  P.wow = (L, all) => {
    const end = F.to || isoLocal(new Date());
    const s1 = addDays(end, -6), s0 = addDays(end, -13), e0 = addDays(end, -7);
    const base = all.filter((i) => { const keep = { ...F, from: '', to: '', day: null }; return matchesWith(i, keep); });
    const inRange = (i, a, b) => dayOf(i) >= a && dayOf(i) <= b;
    const cur = base.filter((i) => inRange(i, s1, end)), prev = base.filter((i) => inRange(i, s0, e0));
    const diff = cur.length - prev.length;
    const sectors = [...new Set([...cur, ...prev].map((i) => i.sector))]
      .map((s) => ({ s, a: cur.filter((i) => i.sector === s).length, b: prev.filter((i) => i.sector === s).length }))
      .sort((x, y) => (y.a - y.b) - (x.a - x.b)).slice(0, 6);
    return `<button type="button" class="kpi" data-week="${s1}|${end}" style="width:100%" aria-label="Show the last 7 days">
      <span class="v">${cur.length} <small class="${diff > 0 ? 'delta-up' : 'delta-down'}" style="font-size:18px">${diff > 0 ? '▲' : diff < 0 ? '▼' : '='} ${Math.abs(diff)}</small></span>
      <span class="l">${shortDate(s1)} to ${shortDate(end)} vs ${prev.length} the week before</span></button>
      <ul class="rank" style="margin-top:10px">${sectors.map((r) => `<li><button type="button" data-f="sector" data-v="${esc(r.s)}"><span>${esc(r.s)}</span>
        <span class="${r.a > r.b ? 'delta-up' : 'delta-down'}">${r.b} → ${r.a}</span></button></li>`).join('')}</ul>`;
  };
  function matchesWith(i, f) { const saved = { ...F }; Object.assign(F, f); const ok = matches(i); Object.assign(F, saved); return ok; }

  P.covered = (L) => {
    const top = [...L].sort((a, b) => b.sources.length - a.sources.length).slice(0, 5);
    const srcs = L.reduce((s, i) => s + i.sources.length, 0);
    const dupes = (META.pipeline && META.pipeline.duplicates_skipped) || 0;
    return hbars(top.map((i) => ({ key: i.id, label: i.organisation, value: i.sources.length, tip: `${i.organisation}: ${i.sources.length} sources merged into one card` })), '_open',
      { note: `${srcs} sources merged into ${L.length} incidents in this view${dupes ? `; ${dupes.toLocaleString('en-AU')} repeat articles skipped by the pipeline so far` : ''}.` });
  };

  // Supplier names cleaned the same way as the pipeline (also tidies older data).
  const GENERIC = new Set(`unnamed unknown undisclosed third party provider providers platform platforms supplier suppliers
    system systems service services vendor software web website portal hosting host booking accommodation reservation
    reservations fundraising employee inquiry enquiry loyalty program programme app application cloud it technology tech
    shared marketing email crm payment payments review reviews data a an the of its for and external outsourced partner`.split(/\s+/));
  function supplierName(name, inc) {
    if (!name) return null;
    const n = String(name).replace(/\s*\([^)]*\)/g, '').replace(/^[\s.,-]+|[\s.,-]+$/g, '');
    const words = n.toLowerCase().replace(/-/g, ' ').match(/[a-z0-9]+/g) || [];
    if (!words.length || words.every((w) => GENERIC.has(w))) return 'Unnamed supplier';
    if ([inc.organisation, inc.parent_organisation].some((x) => x && x.toLowerCase() === n.toLowerCase())) return null;
    return n;
  }
  const suppliersOf = (i) => {
    const s = [...new Set(i.third_parties.map((t) => supplierName(t, i)).filter(Boolean))];
    return s.length > 1 ? s.filter((x) => x !== 'Unnamed supplier') : s; // a named one makes 'unnamed' redundant
  };

  P.graph = (L) => {
    // Supply chain = NAMED suppliers whose breach exposed one or more victims.
    // Parent companies and the victim's own brands are not supply chain links.
    const hubs = new Map();
    let unnamed = 0;
    L.forEach((i) => {
      const sup = suppliersOf(i);
      if (sup.includes('Unnamed supplier') && sup.length === 1) unnamed++;
      sup.filter((s) => s !== 'Unnamed supplier').forEach((s) => {
        const key = s.toLowerCase();
        const h = hubs.get(key) || { name: s, victims: new Map() };
        h.victims.set(i.id, i); hubs.set(key, h);
      });
    });
    const unnamedLine = unnamed ? `<button type="button" class="kpi" data-f="supplier" data-v="Unnamed supplier" style="width:100%;margin-top:10px" aria-label="${unnamed} incidents through an unnamed supplier. Filter to these">
      <span class="v" style="font-size:28px">${unnamed}</span><span class="l">incident${unnamed === 1 ? '' : 's'} came through a supplier that wasn't named</span></button>` : '';
    const all = [...hubs.values()].sort((a, b) => b.victims.size - a.victims.size);
    if (!all.length) return (unnamed ? '' : '<p class="empty">No supplier-linked incidents in this view.</p>') + unnamedLine;
    const multi = all.filter((h) => h.victims.size > 1).slice(0, 6), single = all.filter((h) => h.victims.size === 1).slice(0, 12);
    const trunc = (s, n = 18) => (s.length > n ? s.slice(0, n - 1) + '…' : s);
    const box = $('#p-graph .body'), cols = box && box.clientWidth > 600 ? 4 : 2;
    const cw = 190, W = cols * cw, ch = 200, rowsMulti = Math.ceil(multi.length / cols), pairH = 58;
    const H = rowsMulti * ch + Math.ceil(single.length / cols) * pairH + 8;
    let edges = '', nodes = '';
    const vnode = (v, x, y, ty, anchor) => `<g class="node" tabindex="0" role="button" data-f="_open" data-v="${esc(v.id)}" aria-label="${esc(v.organisation)}. Open its timeline" data-tip="${esc(v.organisation)}">
        <circle class="hit" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="26"/><circle class="victim" cx="${x.toFixed(1)}" cy="${y.toFixed(1)}" r="6"/>
        <text x="${(anchor === 'end' ? x + 6 : x).toFixed(1)}" y="${ty.toFixed(1)}" text-anchor="${anchor}">${esc(trunc(v.organisation, anchor === 'end' ? 22 : 18))}</text></g>`;
    const hnode = (h, x, y, r, lx, ly, anchor) => `<g class="node" tabindex="0" role="button" data-f="supplier" data-v="${esc(h.name)}" data-tip="${esc(h.name)}: exposed ${h.victims.size}" aria-label="Supplier ${esc(h.name)}, linked to ${h.victims.size}. Filter to these">
        <circle class="hit" cx="${x}" cy="${y}" r="26"/><circle class="hub" cx="${x}" cy="${y}" r="${r}"/><text x="${lx}" y="${ly}" text-anchor="${anchor}" font-weight="700">${esc(trunc(h.name, anchor === 'middle' ? 26 : 16))}</text></g>`;
    multi.forEach((h, k) => {
      const cx = (k % cols) * cw + cw / 2, cy = Math.floor(k / cols) * ch + ch / 2 + 8;
      const vs = [...h.victims.values()].slice(0, 6);
      vs.forEach((v, j) => {
        const a = (Math.PI * 2 * j) / vs.length - Math.PI / 2 + Math.PI / vs.length, x = cx + Math.cos(a) * 60, y = cy + Math.sin(a) * 60;
        edges += `<line class="edge" x1="${cx}" y1="${cy}" x2="${x.toFixed(1)}" y2="${y.toFixed(1)}"/>`;
        nodes += vnode(v, x, y, y + (Math.sin(a) >= 0 ? 18 : -10), 'middle');
      });
      nodes += hnode(h, cx, cy, 10 + Math.min(6, h.victims.size), cx, cy - 84, 'middle');
    });
    single.forEach((h, k) => {
      const y = rowsMulti * ch + Math.floor(k / cols) * pairH + 26, x0 = (k % cols) * cw + 26, x1 = x0 + cw - 52;
      const v = [...h.victims.values()][0];
      edges += `<line class="edge" x1="${x0}" y1="${y}" x2="${x1}" y2="${y}"/>`;
      nodes += hnode(h, x0, y, 7, x0 - 6, y - 12, 'start') + vnode(v, x1, y, y + 19, 'end');
    });
    return `<div class="graph"><svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Named suppliers and the organisations exposed through them">${edges}${nodes}</svg></div>
      <div class="legend" style="flex-direction:row;flex-wrap:wrap;gap:12px;margin-top:6px"><span><span class="sw" style="display:inline-block;background:var(--neutral)"></span> Supplier breached</span>
      <span><span class="sw" style="display:inline-block;background:var(--accent)"></span> Organisation exposed through it</span></div>${unnamedLine}`;
  };

  // ---------------------------------------------------------------- cards
  function card(i) {
    const tags = [i.sector, ...i.attack_types, i.state, i.government_level ? i.government_level + ' government' : null].filter(Boolean)
      .map((t) => `<li>${esc(t)}</li>`).join('') + (i.records_affected ? `<li class="rec">${fmtNum(i.records_affected)} records</li>` : '')
      + (i.status === 'claimed' ? '<li class="claim">Unconfirmed claim</li>' : '');
    const extra = [i.parent_organisation && i.parent_organisation !== i.organisation && `Part of ${esc(i.parent_organisation)}`, suppliersOf(i).length && `Via ${esc(suppliersOf(i).join(', '))}`,
      i.threat_actors.length && `Actor: ${esc(i.threat_actors.join(', '))}`, i.data_for_sale && 'Data reported for sale or leaked',
      i.knock_on.length && `Knock-on: ${i.knock_on.map((k) => esc(k.organisation) + (k.impact ? ` (${esc(k.impact)})` : '')).join('; ')}`].filter(Boolean).join(' · ');
    const src = (s) => `<li>${s.primary ? '<span class="badge">PRIMARY</span>' : ''}<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.outlet)}</a>: ${esc(s.title)}${s.date ? ` <span class="muted">(${esc(shortDate(s.date.slice(0, 10)))})</span>` : ''}</li>`;
    const first = i.sources.slice(0, 3).map(src).join('');
    const rest = i.sources.slice(3).map(src).join('');
    return `<article class="card"><p class="date">${fmtDate(dayOf(i))}</p>
      <div class="main"><h3><button type="button" class="title-btn" data-f="_open" data-v="${esc(i.id)}">${esc(i.organisation)}</button></h3><ul class="tags">${tags}</ul>
      <p class="summary">${esc(i.summary)}</p>${extra ? `<p class="merged">${extra}</p>` : ''}
      <button type="button" class="tl-btn" data-f="_open" data-v="${esc(i.id)}">View timeline <span aria-hidden="true">→</span></button></div>
      <div class="srcs"><p class="src-head">${i.sources.length === 1 ? 'Source' : `${i.sources.length} sources merged`}</p>
      <ul class="sources">${first}</ul>${rest ? `<details><summary class="more">Show all ${i.sources.length}</summary><ul class="sources">${rest}</ul></details>` : ''}</div></article>`;
  }

  // ---------------------------------------------------------------- render
  function render() {
    const L = ALL.filter(matches);
    P.kpis(L);
    const put = (id, html) => { $(`#${id} .body`).innerHTML = html; };
    put('p-timeline', P.timeline(L)); put('p-map', P.map(L)); put('p-biggest', P.biggest(L)); put('p-leaked', P.leaked(L));
    put('p-stolen', P.stolen(L)); put('p-sector', P.sector(L)); put('p-type', P.type(L)); put('p-graph', P.graph(L));
    put('p-gov', P.gov(L)); put('p-actors', P.actors(L)); put('p-asx', P.asx(L)); put('p-lag', P.lag(L));
    put('p-dow', P.dow(L)); put('p-wow', P.wow(L, ALL)); put('p-covered', P.covered(L));
    $('#cards').innerHTML = L.length ? L.slice(0, showAll).map(card).join('') + (L.length > showAll ? `<button type="button" class="btn" id="more" style="margin-top:16px">Show ${Math.min(40, L.length - showAll)} more</button>` : '')
      : '<p class="empty">No incidents match these filters.</p>';
    $('#list-count').textContent = `${L.length} incident${L.length === 1 ? '' : 's'} · one card per incident, every outlet's report merged in`;
    renderChips();
  }

  function renderChips() {
    const chips = [];
    for (const k of ['sector', 'type', 'state', 'dataType', 'gov', 'actor', 'dow', 'day', 'org', 'taken', 'supplier', 'asx', 'kit', 'primary']) {
      const v = F[k];
      if (v === null || v === '' || v === false) continue;
      let label = v;
      if (k === 'dow') label = DOW[v];
      if (k === 'org') label = (ALL.find((i) => i.id === v) || {}).organisation || v;
      if (k === 'dataType') label = DATA_LABELS[v];
      if (k === 'taken') label = { taken: 'data taken', not: 'no data taken', unknown: 'not known' }[v];
      if (k === 'supplier' && v === '*') label = 'any supplier';
      if (k === 'day') label = fmtDate(v);
      if (v === true) label = 'yes';
      chips.push(`<button type="button" class="chip" data-clear="${k}" aria-label="Remove filter ${CHIP_LABELS[k]}: ${esc(label)}">${CHIP_LABELS[k]}: ${esc(label)}<span aria-hidden="true">×</span></button>`);
    }
    $('#chips').innerHTML = chips.join('');
  }

  // ---------------------------------------------------------------- events
  document.addEventListener('click', (e) => {
    const t = e.target.closest('[data-f], [data-clear], [data-week], #more, [data-set-theme]');
    if (!t || t.disabled) return;
    if (t.id === 'more') { showAll += 40; render(); return; }
    if (t.dataset.setTheme) { setTheme(t.dataset.setTheme); return; }
    if (t.dataset.clear) {
      const k = t.dataset.clear;
      F[k] = ['sector', 'type'].includes(k) ? '' : typeof F[k] === 'boolean' ? false : null;
      syncForm(); render(); return;
    }
    if (t.dataset.week) { [F.from, F.to] = t.dataset.week.split('|'); F.day = null; syncForm(); render(); return; }
    const k = t.dataset.f; if (!k) return;
    let v = t.dataset.v;
    if (k === '_open') { openTimeline(v, t); return; }
    if (k === 'week') { [F.from, F.to] = v.split('|'); syncForm(); render(); return; }
    if (k === 'dow') v = +v;
    if (['asx', 'kit', 'primary'].includes(k)) v = true;
    if (k === 'sector' || k === 'type') { F[k] = F[k] === v ? '' : v; syncForm(); render(); return; }
    setFilter(k, v); syncForm();
  });
  document.addEventListener('keydown', (e) => {
    if ((e.key === 'Enter' || e.key === ' ') && e.target.matches('g.node[data-f]')) { e.preventDefault(); e.target.dispatchEvent(new MouseEvent('click', { bubbles: true })); }
  });

  function syncForm() {
    $('#f-from').value = F.from; $('#f-to').value = F.to; $('#f-sector').value = F.sector;
    $('#f-type').value = F.type; $('#f-q').value = F.q; $('#f-primary').checked = F.primary;
  }
  function bindForm() {
    const on = (id, ev, fn) => $(id).addEventListener(ev, fn);
    on('#f-from', 'change', (e) => { F.from = e.target.value; render(); });
    on('#f-to', 'change', (e) => { F.to = e.target.value; render(); });
    on('#f-sector', 'change', (e) => { F.sector = e.target.value; render(); });
    on('#f-type', 'change', (e) => { F.type = e.target.value; render(); });
    on('#f-q', 'input', (e) => { F.q = e.target.value.trim(); render(); });
    on('#f-primary', 'change', (e) => { F.primary = e.target.checked; render(); });
    on('#f-reset', 'click', () => {
      Object.assign(F, { from: META.default_view_start || '', to: isoLocal(new Date()), sector: '', type: '', q: '', primary: false, state: null, dataType: null,
        gov: null, actor: null, dow: null, day: null, org: null, taken: null, supplier: null, asx: false, kit: false });
      syncForm(); render();
    });
  }

  // Tooltip that follows the pointer for anything with data-tip.
  const tip = $('#tip');
  document.addEventListener('pointerover', (e) => { const t = e.target.closest('[data-tip]'); if (!t) return; tip.textContent = t.dataset.tip; tip.hidden = false; });
  document.addEventListener('pointermove', (e) => { if (tip.hidden) return; tip.style.left = Math.min(e.clientX + 14, innerWidth - 270) + 'px'; tip.style.top = e.clientY + 14 + 'px'; });
  document.addEventListener('pointerout', (e) => { if (e.target.closest('[data-tip]')) tip.hidden = true; });

  function setTheme(t) {
    document.documentElement.dataset.theme = t;
    try { localStorage.setItem('theme', t); } catch (e) { /* private mode: theme just won't persist */ }
    document.querySelectorAll('[data-set-theme]').forEach((b) => b.setAttribute('aria-pressed', String(b.dataset.setTheme === t)));
    $('meta[name="theme-color"]').content = t === 'xmas' ? '#0b1d15' : '#fbfaf7';
    render();
  }

  let rz; window.addEventListener('resize', () => { clearTimeout(rz); rz = setTimeout(() => ALL.length && render(), 200); });


  // ---------------------------------------------------------------- incident timeline drawer
  let opener = null;
  function timelineEvents(i) {
    const ev = [];
    const labels = new Set((i.milestones || []).map((m) => m.label.toLowerCase()));
    (i.milestones || []).forEach((m) => ev.push({ date: m.date, kind: 'milestone', label: m.label }));
    if (i.detected_date && !labels.has('detected')) ev.push({ date: i.detected_date, kind: 'milestone', label: 'Detected' });
    if (i.disclosed_date && !labels.has('disclosed')) ev.push({ date: i.disclosed_date, kind: 'milestone', label: 'Disclosed' });
    i.sources.forEach((s) => ev.push({ date: (s.date || '').slice(0, 10), kind: 'report', s }));
    // date order; on the same day milestones come before reports
    return ev.filter((e) => e.date).sort((a, b) => a.date.localeCompare(b.date) || (a.kind === 'milestone' ? -1 : 1));
  }
  function openTimeline(id, from) {
    const i = ALL.find((x) => x.id === id);
    if (!i) return;
    opener = from || document.activeElement;
    $('#dr-title').textContent = i.organisation;
    const tags = [i.sector, ...i.attack_types, i.state, i.records_affected ? fmtNum(i.records_affected) + ' records' : null].filter(Boolean);
    let html = `<ul class="tags">${tags.map((t) => `<li>${esc(t)}</li>`).join('')}${i.status === 'claimed' ? '<li class="claim">Unconfirmed claim</li>' : ''}</ul><p class="summary">${esc(i.summary)}</p>`;
    if (i.knock_on.length) html += `<div class="knock"><p class="src-head">Knock-on effects (not breached themselves)</p><ul>${i.knock_on.map((k) => `<li><strong>${esc(k.organisation)}</strong>${k.impact ? `: ${esc(k.impact)}` : ''}</li>`).join('')}</ul></div>`;
    let day = '';
    html += '<ol class="tl">';
    for (const e of timelineEvents(i)) {
      if (e.date !== day) { day = e.date; html += `<li class="tl-day">${fmtDate(day)}</li>`; }
      if (e.kind === 'milestone') {
        html += `<li class="ev ms"><span class="dot" aria-hidden="true"></span><strong>${esc(e.label)}</strong></li>`;
      } else {
        const s = e.s;
        html += `<li class="ev rp${s.primary ? ' primary' : ''}"><span class="dot" aria-hidden="true"></span>
          <div>${s.primary ? '<span class="badge">PRIMARY</span>' : ''}<a href="${esc(s.url)}" target="_blank" rel="noopener">${esc(s.outlet)}</a>
          <div class="ev-title">${esc(s.title)}</div>${s.note ? `<div class="ev-note">${esc(s.note)}</div>` : ''}</div></li>`;
      }
    }
    html += '</ol>';
    $('#dr-body').innerHTML = html;
    $('#scrim').hidden = false; $('#drawer').hidden = false;
    document.body.classList.add('drawer-open');
    history.replaceState(null, '', '#incident=' + encodeURIComponent(id));
    $('#dr-copy').textContent = 'Copy link';
    $('#dr-close').focus();
  }
  function closeTimeline() {
    if ($('#drawer').hidden) return;
    $('#drawer').hidden = true; $('#scrim').hidden = true;
    document.body.classList.remove('drawer-open');
    history.replaceState(null, '', location.pathname + location.search);
    if (opener && opener.focus) opener.focus();
  }
  $('#dr-close').addEventListener('click', closeTimeline);
  $('#scrim').addEventListener('click', closeTimeline);
  $('#drawer').addEventListener('keydown', (e) => { if (e.key === 'Escape') closeTimeline(); });
  $('#dr-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(location.href); $('#dr-copy').textContent = 'Copied'; }
    catch (e) { $('#dr-copy').textContent = 'Copy failed'; }
  });
  const openFromHash = () => { const m = location.hash.match(/^#incident=(.+)$/); if (m) openTimeline(decodeURIComponent(m[1])); };
  window.addEventListener('hashchange', openFromHash);

  // ---------------------------------------------------------------- old app install clean-up
  // The site used to install as an offline app. Remove any service worker and
  // caches left on visitors' devices so nobody gets stuck on a stale copy.
  if ('serviceWorker' in navigator) navigator.serviceWorker.getRegistrations().then((rs) => rs.forEach((r) => r.unregister())).catch(() => {});
  if (window.caches) caches.keys().then((ks) => ks.forEach((k) => caches.delete(k))).catch(() => {});

  // ---------------------------------------------------------------- boot
  const normalise = (raw) => {
    const i = Object.assign({ related_organisations: [], third_parties: [], attack_types: [], data_types: [], threat_actors: [], ransom_demands: [], sources: [], knock_on: [], status: 'confirmed' }, raw);
    if (i.attack_types.length > 1) i.attack_types = i.attack_types.filter((t) => t !== 'Other');
    if (i.data_types.length > 1) i.data_types = i.data_types.filter((t) => t !== 'other');
    return i;
  };

  async function load() {
    const get = async (u) => (await fetch(u, { cache: 'no-cache' })).json();
    let data = await get('data/incidents.json');
    if (!data.incidents || !data.incidents.length) {
      data = await get('data/sample.json');
      const b = $('#banner'); b.hidden = false;
      b.textContent = 'Showing sample data researched on 13 Dec 2026. Live data replaces it after the first pipeline run.';
      document.querySelectorAll('[data-json-link]').forEach((a) => (a.href = 'data/sample.json'));
    }
    META = data.meta || {};
    ALL = data.incidents.map(normalise).sort((a, b) => dayOf(b).localeCompare(dayOf(a)));
    document.querySelectorAll('[data-updated]').forEach((el) => (el.textContent = META.updated
      ? new Date(META.updated).toLocaleString('en-AU', { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit' }) : 'not yet'));
    document.querySelectorAll('[data-year]').forEach((el) => (el.textContent = (META.updated || new Date().toISOString()).slice(0, 4)));
    if (META.population) { $('[data-pop-label]').textContent = META.population.label; $('[data-pop-source]').href = META.population.source; }
    const fill = (sel, vals) => vals.forEach((v) => sel.insertAdjacentHTML('beforeend', `<option>${esc(v)}</option>`));
    fill($('#f-sector'), [...new Set(ALL.map((i) => i.sector))].sort());
    fill($('#f-type'), [...new Set(ALL.flatMap((i) => i.attack_types))].sort());
    F.from = META.default_view_start || ''; F.to = isoLocal(new Date());
    const latest = ALL.length ? dayOf(ALL[0]) : '';
    if (latest > F.to) F.to = latest;
    if (matchMedia('(max-width: 600px)').matches) $('#filters').open = false;
    syncForm(); bindForm();
    setTheme(document.documentElement.dataset.theme);
    openFromHash();  // shareable links: …/#incident=<id>
  }
  load().catch((err) => { $('#cards').innerHTML = `<p class="empty">Could not load data: ${esc(err.message)}</p>`; });
})();
