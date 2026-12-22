// vsfw: menus on touch screens, and confirmation before destructive actions.
// On narrow screens the menu is a drawer; while it is open the page behind it does not scroll.
const setMenu = (open) => {
  const menu = document.querySelector(".menu");
  if (!menu) return;
  menu.classList.toggle("open", open);
  document.body.classList.toggle("menu-open", open);
  const t = document.querySelector(".menu-toggle");
  if (t) { t.setAttribute("aria-expanded", open); t.textContent = open ? "✕" : "☰"; }
  if (open) {
    // Open the section of the current page.
    const here = menu.querySelector(`.dropdown-menu a[href="${location.pathname}"]`) ||
      [...menu.querySelectorAll(".dropdown-menu a")].find((a) => location.pathname.startsWith(a.getAttribute("href") + "/"));
    if (here) { here.setAttribute("aria-current", "page"); here.closest(".dropdown").classList.add("open"); }
  }
};
document.addEventListener("click", (e) => {
  const label = e.target.closest(".dropdown-label");
  document.querySelectorAll(".dropdown.open").forEach((d) => {
    if (!label || d !== label.parentElement) d.classList.remove("open");
  });
  if (label) label.parentElement.classList.toggle("open");
  if (e.target.closest(".menu-toggle")) setMenu(!document.body.classList.contains("menu-open"));
});
document.addEventListener("keydown", (e) => {
  if (e.key === "Escape" && document.body.classList.contains("menu-open")) setMenu(false);
});
// Back from a page restored from the cache: the drawer starts closed.
window.addEventListener("pageshow", () => setMenu(false));
window.matchMedia("(min-width: 901px)").addEventListener("change", (m) => { if (m.matches) setMenu(false); });

// A background request answered with the login page: the session ended (it expired, or
// the web interface restarted). Say so once, at the top of the page.
const sessionEnded = (r) => {
  if (!r.redirected || !new URL(r.url).pathname.startsWith("/login")) return false;
  if (!document.querySelector(".session-ended")) {
    // Covers the page: nothing on it works without a session.
    const d = document.createElement("div");
    d.className = "session-ended";
    d.setAttribute("role", "alertdialog");
    d.setAttribute("aria-modal", "true");
    d.setAttribute("aria-labelledby", "session-ended-title");
    const box = document.createElement("div");
    box.className = "session-ended-box";
    const h = document.createElement("h2");
    h.id = "session-ended-title";
    h.textContent = "Session ended";
    const p = document.createElement("p");
    p.textContent = "The session has ended: it expired, or the web interface was restarted. This page no longer updates.";
    const a = document.createElement("a");
    a.className = "btn btn-primary";
    a.href = "/login";
    a.textContent = "Log in again";
    box.append(h, p, a);
    d.append(box);
    document.body.append(d);
    document.body.classList.add("session-ended-open");
    a.focus();
  }
  return true;
};

// Tables with a heading row show as cards on phones: each cell carries its column's heading.
const labelTables = (root) => root.querySelectorAll("table.table").forEach((t) => {
  const head = t.tHead && t.tHead.rows[0];
  if (!head || t.classList.contains("no-stack")) return;
  const labels = [];
  for (const th of head.cells) for (let i = 0; i < (th.colSpan || 1); i++) labels.push(th.textContent.trim());
  t.classList.add("stack");
  for (const body of t.tBodies) for (const tr of body.rows) {
    let col = 0;
    for (const td of tr.cells) {
      // The row's own on/off switch (column "On", or the first column) needs no heading: it
      // opens the card. Any other switch (NTS, logging, ...) keeps its heading.
      const onlySwitch = td.children.length === 1 && td.querySelector(":scope > form > .switch, :scope > .switch");
      const rowSwitch = onlySwitch && (col === 0 || /^(on|enabled?)$/i.test(labels[col] || ""));
      if (td.colSpan === 1 && labels[col] && !rowSwitch && !td.classList.contains("actions")) td.dataset.label = labels[col];
      col += td.colSpan || 1;
    }
  }
});
labelTables(document);

// Dashboard (and .live-panels pages): every 5 seconds while the page is visible, fetch it again and replace the
// panels whose content changed. Traffic charts update themselves; a panel holding the
// keyboard focus is left alone. Stops when the session has ended.
(() => {
  if (!document.querySelector(".dash, .live-panels")) return;
  const key = (p) => (p.querySelector(".panel-heading h2") || {}).textContent;
  const live = (root) => [...root.querySelectorAll(".dash .panel, .live-panels .panel")].filter((p) => !p.querySelector(".traffic-chart"));
  const note = document.createElement("span");
  note.className = "muted live-note";
  note.textContent = "Updated every 5 s";
  const first = document.querySelector(".dash .panel-heading");
  if (first) first.appendChild(note);
  let busy = false, stopped = false;
  const refresh = async () => {
    if (busy || stopped || document.hidden) return;
    busy = true;
    try {
      // Marked as the live refresh: the server then starts no release check (GitHub).
      const r = await fetch(location.pathname, { headers: { Accept: "text/html", "X-Vsfw-Live": "1" }, cache: "no-store" });
      if (sessionEnded(r) || !r.ok || r.redirected) {
        stopped = true;
        note.textContent = "Not updating";
        return;
      }
      const doc = new DOMParser().parseFromString(await r.text(), "text/html");
      labelTables(doc);
      let changed = 0;
      const fresh = new Map(live(doc).map((p) => [key(p), p.querySelector(".panel-body")]));
      for (const p of live(document)) {
        const body = p.querySelector(".panel-body"), nb = fresh.get(key(p));
        if (!body || !nb || body.contains(document.activeElement)) continue;
        if (body.innerHTML !== nb.innerHTML) {
          body.replaceWith(document.adoptNode(nb));
          changed++;
          if (typeof initSort === "function") initSort(nb);
        }
      }
      note.textContent = "Updated " + new Date().toLocaleTimeString();
      note.dataset.changed = changed;
    } catch (_) {
      note.textContent = "Firewall not reachable; retrying";
    } finally {
      busy = false;
    }
  };
  setInterval(refresh, 5000);
  document.addEventListener("visibilitychange", () => { if (!document.hidden) refresh(); });
})();

document.addEventListener("submit", (e) => {
  const msg = e.target.dataset.confirm;
  if (msg && !window.confirm(msg)) { e.preventDefault(); return; }
  // Switches, row buttons and forms come back to the same page: keep the scroll position.
  sessionStorage.setItem("vsfw-scroll", JSON.stringify({ path: location.pathname, y: scrollY, at: Date.now() }));
});
(() => {
  const saved = JSON.parse(sessionStorage.getItem("vsfw-scroll") || "null");
  sessionStorage.removeItem("vsfw-scroll");
  if (saved && saved.path === location.pathname && Date.now() - saved.at < 30000 && !location.hash) {
    window.scrollTo(0, saved.y);
  }
})();

// Pickers: show the free-form field only when "other" is selected.
document.addEventListener("change", (e) => {
  const sel = e.target.closest("select[data-custom]");
  if (!sel) return;
  const input = sel.parentElement.querySelector("input");
  input.hidden = sel.value !== sel.dataset.custom;
  if (!input.hidden) input.focus();
});

// Table rows with data-href open their page (clicks on controls and on expandable
// details, such as Client Usage's "and N more", excepted).
document.addEventListener("click", (e) => {
  const tr = e.target.closest("tr[data-href]");
  if (tr && !e.target.closest("a, button, form, input, select, textarea, label, details")) location.href = tr.dataset.href;
});
document.addEventListener("keydown", (e) => {
  const tr = e.target.closest && e.target.closest("tr[data-href]");
  if (tr && e.key === "Enter" && e.target === tr) location.href = tr.dataset.href;
});

// Countdown for an unconfirmed change; reload once the rollback has had time to run.
(() => {
  const els = document.querySelectorAll(".countdown[data-left]");
  if (!els.length) return;
  const end = Date.now() / 1000 + Number(els[0].dataset.left);
  const tick = () => {
    const left = Math.max(0, Math.round(end - Date.now() / 1000));
    els.forEach((el) => (el.textContent = left));
    if (left === 0) { clearInterval(timer); setTimeout(() => location.reload(), 5000); }
  };
  const timer = setInterval(tick, 1000);
})();

// Times recorded by the server (UTC) in the browser's time zone.
document.querySelectorAll("time[data-ts]").forEach((t) => {
  const d = new Date(Number(t.dataset.ts) * 1000);
  t.title = t.textContent;
  t.textContent = d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "medium" });
});

// Dynamic DNS form: field labels and visibility follow the selected service.
document.addEventListener("change", (e) => {
  const sel = e.target.closest("select[data-ddns]");
  if (!sel) return;
  const o = sel.selectedOptions[0].dataset;
  const set = (id, label) => {
    const row = document.getElementById("row-" + id);
    if (row) row.hidden = !label;
    const l = document.getElementById("lbl-" + id);
    if (l && label) l.textContent = label;
  };
  set("domain", o.zone);
  set("username", o.user);
  set("secret", o.secret);
  set("extra", o.extra);
  document.getElementById("row-rfc2136").hidden = sel.value !== "rfc2136";
  document.getElementById("lbl-password").textContent = o.pass;
  document.getElementById("provider-help").textContent = o.help;
});

// Traffic charts: In and Out (bits per second) from /status/traffic/data, with a
// crosshair tooltip; the last hour refreshes every 5 seconds.
(() => {
  const NS = "http://www.w3.org/2000/svg";
  const fmt = (b) => {
    const [v, u] = b >= 1e9 ? [b / 1e9, "Gbit/s"] : b >= 1e6 ? [b / 1e6, "Mbit/s"] : b >= 1e3 ? [b / 1e3, "kbit/s"] : [b, "bit/s"];
    return (v >= 100 || u === "bit/s" ? v.toFixed(0) : v.toFixed(1)) + " " + u;
  };
  const nice = (m) => {
    if (m <= 0) return 1000;
    const p = Math.pow(10, Math.floor(Math.log10(m)));
    return [1, 2, 2.5, 5, 10].map((k) => k * p).find((v) => v >= m);
  };
  const el = (name, attrs, parent) => {
    const e = document.createElementNS(NS, name);
    for (const k in attrs) e.setAttribute(k, attrs[k]);
    if (parent) parent.appendChild(e);
    return e;
  };
  const timeLabel = (t, range, span) => {
    const d = new Date(t * 1000);
    if (range === "month" || range === "week") return d.toLocaleDateString([], { month: "short", day: "numeric" });
    return d.toLocaleTimeString([], span < 600 ? { hour: "2-digit", minute: "2-digit", second: "2-digit" } : { hour: "2-digit", minute: "2-digit" });
  };

  function draw(box, data) {
    const range = box.dataset.range;
    const pts = data.points;
    const W = box.clientWidth, H = box.clientHeight;
    const m = { l: 62, r: 8, t: 8, b: 20 };
    box.textContent = "";
    const svg = el("svg", { viewBox: `0 0 ${W} ${H}`, role: "img" }, box);
    if (pts.length < 2) {
      el("text", { x: W / 2, y: H / 2, "text-anchor": "middle", class: "empty" }, svg).textContent = "Collecting data…";
      return;
    }
    // A chart limited to a recent window always spans the whole window; data fills in
    // from the right.
    const win = Number(box.dataset.window || 0);
    const t1 = pts[pts.length - 1][0], t0 = win ? t1 - win : pts[0][0];
    const rows = box.dataset.compact ? 2 : 4;
    // Round gridline steps (1, 2, 2.5 or 5 times a power of ten).
    const ystep = nice(Math.max(...pts.map((p) => Math.max(p[1], p[2]))) / rows);
    const ymax = ystep * rows;
    const x = (t) => m.l + ((t - t0) / Math.max(1, t1 - t0)) * (W - m.l - m.r);
    const y = (v) => H - m.b - (v / ymax) * (H - m.t - m.b);
    for (let i = 0; i <= rows; i++) {
      const v = (ymax * i) / rows, yy = y(v);
      el("line", { x1: m.l, x2: W - m.r, y1: yy, y2: yy, class: "grid" }, svg);
      el("text", { x: m.l - 6, y: yy + 4, "text-anchor": "end", class: "axis" }, svg).textContent = fmt(v);
    }
    // Time labels: a chart limited to a recent window counts back from "now"; others show
    // clock times. As many labels as fit without touching (about 7 px per character).
    const rel = win > 0;
    const label = (t) => {
      if (!rel) return timeLabel(t, range, t1 - t0);
      const ago = Math.round((t1 - t) / 30) / 2; // minutes, to the half minute
      return ago === 0 ? "now" : `${ago} min ago`;
    };
    const longest = rel ? "2.5 min ago".length : Math.max(label(t0).length, label(t1).length, 5);
    const ticks = Math.max(1, Math.min(6, Math.floor((W - m.l - m.r) / (longest * 7 + 24))));
    for (let i = 0; i <= ticks; i++) {
      const t = t0 + ((t1 - t0) * i) / ticks;
      el("text", { x: x(t), y: H - 4, "text-anchor": i === 0 ? "start" : i === ticks ? "end" : "middle", class: "axis" }, svg).textContent = label(t);
    }
    // Break the lines where samples are missing (the web interface was not running);
    // data with "zero" set has every bucket, so a line never breaks.
    const segs = [[]];
    pts.forEach((p, i) => {
      if (!data.zero && i > 0 && p[0] - pts[i - 1][0] > data.step * 2.5) segs.push([]);
      segs[segs.length - 1].push(p);
    });
    for (const [k, cls] of [[1, "in"], [2, "out"]]) {
      for (const s of segs) {
        if (s.length < 2) continue;
        const line = s.map((p, i) => (i ? "L" : "M") + x(p[0]).toFixed(1) + " " + y(p[k]).toFixed(1)).join("");
        el("path", { d: line + `L${x(s[s.length - 1][0]).toFixed(1)} ${y(0)}L${x(s[0][0]).toFixed(1)} ${y(0)}Z`, class: "wash-" + cls }, svg);
        el("path", { d: line, class: "line " + cls }, svg);
      }
    }
    // Hover: crosshair, dots and a tooltip at the nearest sample.
    const cross = el("line", { y1: m.t, y2: H - m.b, class: "cross", visibility: "hidden" }, svg);
    const dIn = el("circle", { r: 4, class: "dot", fill: "var(--series-in)", visibility: "hidden" }, svg);
    const dOut = el("circle", { r: 4, class: "dot", fill: "var(--series-out)", visibility: "hidden" }, svg);
    const tip = document.createElement("div");
    tip.className = "traffic-tip";
    tip.hidden = true;
    box.appendChild(tip);
    const hit = el("rect", { x: m.l, y: 0, width: W - m.l - m.r, height: H, fill: "transparent" }, svg);
    hit.addEventListener("mousemove", (e) => {
      const r = svg.getBoundingClientRect();
      const tx = t0 + ((e.clientX - r.left - m.l) / (W - m.l - m.r)) * (t1 - t0);
      let best = pts[0];
      for (const p of pts) if (Math.abs(p[0] - tx) < Math.abs(best[0] - tx)) best = p;
      const px = x(best[0]);
      for (const [c, v] of [[cross, null], [dIn, best[1]], [dOut, best[2]]]) {
        c.setAttribute("visibility", "visible");
        if (v === null) { c.setAttribute("x1", px); c.setAttribute("x2", px); } else { c.setAttribute("cx", px); c.setAttribute("cy", y(v)); }
      }
      const d = new Date(best[0] * 1000);
      tip.innerHTML = "";
      const head = document.createElement("div");
      head.textContent = range === "month" || range === "week" ? d.toLocaleString([], { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit" }) : d.toLocaleTimeString();
      tip.appendChild(head);
      const [nIn, nOut] = (box.dataset.names || "In,Out").split(",");
      for (const [cls, name, v] of [["key-in", nIn, best[1]], ["key-out", nOut, best[2]]]) {
        const row = document.createElement("div");
        const k = document.createElement("span");
        k.className = "key " + cls;
        row.append(k, `${name} ${fmt(v)}`);
        tip.appendChild(row);
      }
      tip.hidden = false;
      const left = px + 12 + tip.offsetWidth > W ? px - 12 - tip.offsetWidth : px + 12;
      tip.style.left = left + "px";
    });
    hit.addEventListener("mouseleave", () => {
      tip.hidden = true;
      for (const c of [cross, dIn, dOut]) c.setAttribute("visibility", "hidden");
    });
  }

  // Now, average and peak of the points shown, in the table under the chart.
  function figures(box, pts) {
    const t = box.parentElement.querySelector(".traffic-figures tbody");
    if (!t) return;
    [1, 2].forEach((k, row) => {
      const v = pts.map((p) => p[k] || 0);
      const cells = t.rows[row] && t.rows[row].cells;
      if (!cells || cells.length < 4) return;
      cells[1].textContent = fmt(v.length ? v[v.length - 1] : 0);
      cells[2].textContent = fmt(v.length ? v.reduce((a, b) => a + b, 0) / v.length : 0);
      cells[3].textContent = fmt(Math.max(0, ...v));
    });
  }

  async function load(box) {
    try {
      // data-src: another source of the same data (Client Usage).
      const r = await fetch(box.dataset.src || `/status/traffic/data?dev=${encodeURIComponent(box.dataset.dev)}&range=${box.dataset.range}`);
      if (sessionEnded(r)) return;
      if (!r.ok) return;
      const data = await r.json();
      const w = Number(box.dataset.window || 0);
      if (w && data.points.length) {
        const last = data.points[data.points.length - 1][0];
        data.points = data.points.filter((p) => p[0] + w >= last);
      }
      draw(box, data);
      figures(box, data.points);
    } catch (_) { /* keep the last drawing */ }
  }

  // Charts added later (Client Usage's row graphs) are drawn with this.
  window.vsfwChart = load;
  const boxes = [...document.querySelectorAll(".traffic-chart")];
  boxes.forEach(load);
  // Client Usage (data-src) changes once a minute: drawn when the page opens.
  const live = boxes.filter((b) => b.dataset.range !== "month" && !b.dataset.src);
  // The dashboard's "live" charts gain a point each second, the hour charts every 5 s.
  const every = live.some((b) => b.dataset.range === "live") ? 1000 : live.some((b) => b.dataset.range === "hour") ? 5000 : 60000;
  let inflight = false;
  if (live.length) setInterval(async () => {
    if (document.hidden || inflight || document.querySelector(".session-ended")) return;
    inflight = true;
    try { await Promise.all(live.map(load)); } finally { inflight = false; }
  }, every);
  let rt;
  window.addEventListener("resize", () => { clearTimeout(rt); rt = setTimeout(() => document.querySelectorAll(".traffic-chart").forEach(load), 200); });
})();

// System > Updates: follow the installation's log while it runs, then reload the page.
(() => {
  const pre = document.querySelector("pre[data-update-log]");
  if (!pre) return;
  // An update restarts the web interface: say so while it does not answer.
  const note = document.createElement("p");
  note.className = "help update-log-note";
  pre.after(note);
  let down = 0;
  const follow = () => pre.scrollHeight - pre.scrollTop - pre.clientHeight < 40;
  pre.scrollTop = pre.scrollHeight;
  const tick = async () => {
    try {
      const r = await fetch(pre.dataset.updateLog, { headers: { Accept: "application/json" } });
      if (sessionEnded(r)) return;
      if (r.ok) {
        down = 0;
        note.textContent = "";
        const d = await r.json();
        const stay = follow();
        if (d.log !== pre.textContent) pre.textContent = d.log;
        if (stay) pre.scrollTop = pre.scrollHeight;
        if (!d.running) { setTimeout(() => location.reload(), 1500); return; }
      }
    } catch (_) {
      // The web interface is restarting (the update installs a new vsfw); try again.
      if (++down >= 2) note.textContent = "The web interface is restarting with the new version; the log continues when it is back.";
    }
    setTimeout(tick, 2000);
  };
  setTimeout(tick, 2000);
})();

// Forms marked data-busy: the submit button shows that the request is running.
const setBusy = (form, on) => {
  const b = form.querySelector("button[type=submit]");
  if (!b) return;
  if (on) {
    b.dataset.label = b.textContent;
    b.style.minWidth = b.offsetWidth + "px";
    b.textContent = form.dataset.busy;
    b.disabled = true;
    b.setAttribute("aria-busy", "true");
  } else if (b.dataset.label !== undefined) {
    b.textContent = b.dataset.label;
    b.disabled = false;
    b.removeAttribute("aria-busy");
  }
};
document.addEventListener("submit", (e) => {
  const f = e.target;
  if (e.defaultPrevented || !f.dataset.busy) return;
  // Diagnostics with data-stream: post with fetch and show the output as it arrives.
  const out = f.dataset.stream && document.querySelector("[data-stream-out]");
  if (out) {
    e.preventDefault();
    runStream(f, out);
  }
  setBusy(f, true);
});
// Back/forward cache: a page left while busy comes back usable.
window.addEventListener("pageshow", () => document.querySelectorAll("form[data-busy]").forEach((f) => setBusy(f, false)));

// <pre data-stream-out>: the output text as it comes.
// <tbody data-stream-out="trace">: one JSON line per traceroute hop, in any order.
// <tbody data-stream-out="mtr">: one JSON line per second, the whole mtr table.
const runStream = async (f, out) => {
  const mode = out.dataset.streamOut;
  const trace = mode === "trace";
  const json = trace || mode === "mtr";
  const panel = out.closest(".panel");
  const err = document.querySelector("[data-stream-err]");
  const fail = (msg) => {
    if (err && json) {
      err.textContent = msg;
      err.hidden = false;
      out.replaceChildren();
      if (panel) panel.hidden = true;
    }
    else out.textContent += (out.textContent ? "\n" : "") + msg;
  };
  out.textContent = "";
  if (err) err.hidden = true;
  if (panel) panel.hidden = json; // a route table appears with its first hop
  let rest = "";
  const take = (text) => {
    if (!json) { out.textContent += text; return; }
    rest += text;
    const lines = rest.split("\n");
    rest = lines.pop();
    for (const l of lines) if (l.trim()) (trace ? traceHop : mtrTable)(out, JSON.parse(l), fail);
  };
  try {
    const r = await fetch(f.dataset.stream, { method: "POST", body: new URLSearchParams(new FormData(f)) });
    if (sessionEnded(r)) return;
    if (!r.ok) { fail((await r.text()) || "The request failed."); return; }
    const reader = r.body.getReader();
    const dec = new TextDecoder();
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      take(dec.decode(value, { stream: true }));
    }
    take(dec.decode() + "\n");
    // Rows still waiting got no line: they were past the destination.
    if (trace) out.querySelectorAll("tr[data-waiting]").forEach((tr) => tr.remove());
  } catch (e) {
    fail("The connection to the firewall was lost.");
  } finally {
    setBusy(f, false);
  }
};

// mtr's table so far: every row redrawn from the snapshot.
const mtrTable = (tbody, m, fail) => {
  if (m.error) { fail(m.error); return; }
  const panel = tbody.closest(".panel");
  const note = panel.querySelector("[data-mtr-note]");
  if (note) note.textContent = m.done ? "done" : "running…";
  if (!m.hops.length) return;
  panel.hidden = false;
  const ms = (v) => (v === null || v === undefined ? "–" : v.toFixed(1));
  const rows = m.hops.map((h) => {
    const tr = document.createElement("tr");
    const td = (text, cls) => { const c = document.createElement("td"); if (cls) c.className = cls; c.textContent = text; tr.append(c); return c; };
    td(String(h.hop));
    if (h.address === null) td("no answer", "muted"); else td(h.address, "mono");
    const loss = td(h.sent ? h.loss.toFixed(1) + " %" : "–");
    if (h.loss >= 50) loss.className = "text-danger"; else if (h.loss > 0) loss.className = "text-warn";
    td(String(h.sent));
    for (const v of [h.last, h.avg, h.best, h.worst, h.stdev]) td(ms(v), "nowrap");
    return tr;
  });
  tbody.replaceChildren(...rows);
};

// One traceroute hop: rows up to it exist (earlier ones "waiting…" until their answer);
// the destination's row is the last.
const traceHop = (tbody, h, fail) => {
  if (h.error) { fail(h.error); return; }
  tbody.closest(".panel").hidden = false;
  const cell = (cls, ...kids) => { const td = document.createElement("td"); if (cls) td.className = cls; td.append(...kids); return td; };
  const muted = (t) => { const s = document.createElement("span"); s.className = "muted"; s.textContent = t; return s; };
  while (tbody.rows.length < h.hop) {
    const tr = tbody.insertRow();
    tr.dataset.waiting = "";
    tr.append(cell("", String(tbody.rows.length)), cell("mono", muted("waiting…")), cell("small"));
  }
  const tr = tbody.rows[h.hop - 1];
  delete tr.dataset.waiting;
  const addr = h.address === null ? [muted("no answer")] : [h.address];
  if (h.destination) {
    const b = document.createElement("span");
    b.className = "badge badge-ok";
    b.textContent = "destination";
    addr.push(" ", b);
    while (tbody.rows.length > h.hop) tbody.deleteRow(-1);
  }
  tr.replaceChildren(cell("", String(h.hop)), cell("mono", ...addr), cell("small", h.time));
};

// Sortable tables: a click on a column heading sorts the rows by it, a second click
// reverses. Ordered lists (firewall rules, outbound NAT, DNS servers, traceroute) are
// marked data-nosort or "rules". The choice is kept for the page while the session lasts.
const sortKey = (td) => {
  if (!td) return null;
  if (td.dataset.sort !== undefined) return [1, Number(td.dataset.sort) || td.dataset.sort];
  const ts = td.querySelector("time[data-ts]");
  if (ts) return [1, Number(ts.dataset.ts)];
  // Lines of a cell are separate words: an address, a <br> and another address.
  const words = td.cloneNode(true);
  for (const e of words.querySelectorAll("br, div, details")) e.before(" ");
  const t = words.textContent.replace(/\s+/g, " ").trim();
  if (!t || t === "-" || t === "—") return null;
  // IPv4, with an optional /prefix or :port
  let m = t.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})(?:[/:](\d+))?\b/);
  if (m) return [2, m.slice(1, 6).map((x) => String(Number(x || 0)).padStart(5, "0")).join(".")];
  // IPv6 (optionally %scope, /prefix, [..]:port)
  m = t.match(/^\[?([0-9a-f]*:[0-9a-f:]*:[0-9a-f:]*)(%\S+?)?\]?(?:[/:](\d+))?(?:\s|$)/i);
  if (m) {
    const [a, b = ""] = m[1].split("::");
    const ga = a ? a.split(":") : [], gb = b ? b.split(":") : [];
    const groups = m[1].includes("::") ? [...ga, ...Array(8 - ga.length - gb.length).fill("0"), ...gb] : ga;
    return [3, groups.map((g) => g.padStart(4, "0")).join(":") + (m[2] || "") + "/" + String(m[3] || 0).padStart(5, "0")];
  }
  // Sizes, rates and durations: a number and a unit, possibly several ("2 days 3 hours").
  const units = { b: 1, kb: 1e3, kib: 1024, mb: 1e6, mib: 1048576, gb: 1e9, gib: 1073741824, tb: 1e12, tib: 1099511627776,
    "bit/s": 1, "kbit/s": 1e3, "mbit/s": 1e6, "gbit/s": 1e9, "kb/s": 8e3, "mb/s": 8e6,
    ms: 0.001, s: 1, sec: 1, second: 1, seconds: 1, min: 60, minute: 60, minutes: 60, h: 3600, hour: 3600, hours: 3600,
    d: 86400, day: 86400, days: 86400, w: 604800, week: 604800, weeks: 604800 };
  const parts = [...t.matchAll(/(-?\d+(?:\.\d+)?)\s*([a-z/]+)/gi)];
  if (parts.length && parts.every((p) => units[p[2].toLowerCase()] !== undefined) &&
      t.replace(/(-?\d+(?:\.\d+)?)\s*([a-z/]+)/gi, "").replace(/\bago\b/, "").trim() === "") {
    return [1, parts.reduce((s, p) => s + Number(p[1]) * units[p[2].toLowerCase()], 0)];
  }
  m = t.match(/^-?\d+(?:[.,]\d+)?\s*%?$/);
  if (m) return [1, Number(t.replace(/[,%\s]/g, ""))];
  return [4, t.toLowerCase()];
};
const cmpKeys = (a, b) => {
  if (a === null || b === null) return (a === null) - (b === null);
  if (a[0] !== b[0]) return a[0] - b[0];
  if (typeof a[1] === "number" && typeof b[1] === "number") return a[1] - b[1];
  // Addresses are fixed-width keys: compare them character by character. Text compares
  // naturally (host2 before host10).
  if (a[0] === 2 || a[0] === 3) return a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0;
  return String(a[1]).localeCompare(String(b[1]), undefined, { numeric: true });
};
const sortStore = (t) => "vsfw-sort:" + location.pathname + ":" + [...document.querySelectorAll("table.table")].indexOf(t);
// Rows of class row-detail (opened under a row, such as Client Usage's graphs) stay
// under their row.
const sortTable = (t, col, dir) => {
  const body = t.tBodies[0];
  if (!body || body.querySelector("td.empty") || [...body.querySelectorAll("td[colspan]")].some((td) => !td.closest("tr.row-detail"))) return;
  const under = new Map([...body.rows].filter((tr) => tr.classList.contains("row-detail")).map((d) => [d.previousElementSibling, d]));
  const rows = [...body.rows].filter((tr) => !tr.classList.contains("row-detail")).map((tr, i) => [tr, sortKey(tr.cells[col]), i]);
  rows.sort((a, b) => {
    // Empty cells stay last either way.
    if (a[1] === null || b[1] === null) return cmpKeys(a[1], b[1]) || a[2] - b[2];
    return dir * cmpKeys(a[1], b[1]) || a[2] - b[2];
  });
  body.append(...rows.flatMap((r) => (under.has(r[0]) ? [r[0], under.get(r[0])] : [r[0]])));
  for (const th of t.tHead.rows[0].cells) th.removeAttribute("aria-sort");
  t.tHead.rows[0].cells[col].setAttribute("aria-sort", dir > 0 ? "ascending" : "descending");
};
const initSort = (root) => root.querySelectorAll("table.table").forEach((t) => {
  const head = t.tHead && t.tHead.rows[0];
  if (!head || t.matches("[data-nosort], .rules, .kv") || t.tBodies.length !== 1) return;
  [...head.cells].forEach((th, col) => {
    if (th.colSpan > 1 || th.classList.contains("actions") || !th.textContent.trim() || th.querySelector("button.sort")) return;
    const b = document.createElement("button");
    b.type = "button";
    b.className = "sort";
    b.append(...th.childNodes);
    b.title = "Sort by " + b.textContent.trim();
    th.append(b);
    b.addEventListener("click", () => {
      const dir = th.getAttribute("aria-sort") === "ascending" ? -1 : 1;
      sortTable(t, col, dir);
      sessionStorage.setItem(sortStore(t), JSON.stringify({ col, dir }));
    });
  });
  const saved = JSON.parse(sessionStorage.getItem(sortStore(t)) || "null");
  if (saved && head.cells[saved.col] && head.cells[saved.col].querySelector("button.sort")) sortTable(t, saved.col, saved.dir);
});
initSort(document);
// Themes: the Account page's list and the top bar's menu (◐), both applied at once.
const setTheme = (t) => {
  try { if (t === "auto") localStorage.removeItem("vsfw-theme"); else localStorage.setItem("vsfw-theme", t); } catch (e) { /* not kept */ }
  if (t === "auto") delete document.documentElement.dataset.theme; else document.documentElement.dataset.theme = t;
  const sel = document.getElementById("theme");
  if (sel) sel.value = t;
  document.querySelectorAll("[data-set-theme]").forEach((b) => b.setAttribute("aria-checked", b.dataset.setTheme === t));
};
const currentTheme = () => document.documentElement.dataset.theme || "auto";
const themeSel = document.getElementById("theme");
if (themeSel) themeSel.addEventListener("change", () => setTheme(themeSel.value));
const themeMenu = document.querySelector(".theme-menu");
if (themeMenu) {
  themeMenu.hidden = false;
  const btn = themeMenu.querySelector(".theme-toggle");
  const open = (o) => { themeMenu.classList.toggle("open", o); btn.setAttribute("aria-expanded", o); };
  btn.addEventListener("click", (e) => { e.stopPropagation(); open(!themeMenu.classList.contains("open")); });
  themeMenu.querySelectorAll("[data-set-theme]").forEach((b) => b.addEventListener("click", () => { setTheme(b.dataset.setTheme); open(false); btn.focus(); }));
  document.addEventListener("click", (e) => { if (!themeMenu.contains(e.target)) open(false); });
  document.addEventListener("keydown", (e) => { if (e.key === "Escape" && themeMenu.classList.contains("open")) { open(false); btn.focus(); } });
}
setTheme(currentTheme());

// Client Usage: a device's row opens (and closes) a larger graph of it, under the row.
(() => {
  const toggle = (tr) => {
    const next = tr.nextElementSibling;
    if (next && next.classList.contains("row-detail")) {
      next.remove();
      tr.setAttribute("aria-expanded", "false");
      return;
    }
    const d = document.createElement("tr");
    d.className = "row-detail";
    const td = document.createElement("td");
    td.colSpan = tr.cells.length;
    const box = document.createElement("div");
    box.className = "traffic-chart";
    box.dataset.src = tr.dataset.graph;
    box.dataset.range = tr.dataset.range;
    box.dataset.names = "Download,Upload";
    box.setAttribute("aria-label", "Internet traffic of " + tr.dataset.who);
    td.append(box);
    d.append(td);
    tr.after(d);
    tr.setAttribute("aria-expanded", "true");
    if (window.vsfwChart) window.vsfwChart(box);
  };
  document.addEventListener("click", (e) => {
    const tr = e.target.closest("tr.usage-row");
    if (tr && !e.target.closest("a, button, details")) toggle(tr);
  });
  document.addEventListener("keydown", (e) => {
    if ((e.key === "Enter" || e.key === " ") && e.target.matches && e.target.matches("tr.usage-row")) { e.preventDefault(); toggle(e.target); }
  });
})();

// A filter box over a table (Status > Devices): rows with all the typed words stay.
document.querySelectorAll("input[data-filter-table]").forEach((input) => {
  const table = document.getElementById(input.dataset.filterTable);
  if (!table) return;
  input.hidden = false;
  const apply = () => {
    const words = input.value.toLowerCase().split(/\s+/).filter(Boolean);
    for (const tr of table.tBodies[0].rows) {
      const t = tr.textContent.toLowerCase();
      tr.hidden = !words.every((w) => t.includes(w));
    }
  };
  input.addEventListener("input", apply);
  apply();
});
