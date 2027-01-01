// pqbench live demo: the page. Plain JS, no build step. All timing comes from the Linux client
// backend (kernel-side socket timing around the TLS handshake), never from browser timers.
"use strict";

const MODES = ["classical", "pq-baseline", "pq-ack2"];
const LABEL = { "classical": "Classical", "pq-baseline": "Post-quantum", "pq-ack2": "PQ + ack_hold2" };
const COLOR = { "classical": "var(--classical)", "pq-baseline": "var(--pq-baseline)", "pq-ack2": "var(--pq-ack2)" };
const $ = (id) => document.getElementById(id);
let S = { results: [], messages: [], settings: { mode: "pq-baseline", drop: false, reconnect: true }, name: "" };
let busy = false;

async function api(path, body) {
  const r = await fetch(path, body === undefined ? {} : {
    method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) });
  const j = await r.json();
  if (!r.ok || j.error) throw new Error(j.error || r.statusText);
  return j;
}

function fmt(ms) { return ms >= 100 ? Math.round(ms).toString() : ms.toFixed(0); }
function median(a) {
  if (!a.length) return null;
  const s = [...a].sort((x, y) => x - y), m = s.length >> 1;
  return s.length % 2 ? s[m] : (s[m - 1] + s[m]) / 2;
}
function esc(s) { return String(s).replace(/[&<>"]/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;" }[c])); }

function chip(t) {
  if (!t || t.total_ms === undefined) return "";
  const what = t.reused ? "reused connection, no handshake"
    : `${fmt(t.total_ms)} ms to connect${t.dropped ? ", lost packet" : ""}`;
  return `<span class="chip"><i class="sw" style="background:${COLOR[t.mode]}"></i>${LABEL[t.mode] || t.mode}: ${what}</span>`;
}

function renderMessages() {
  const box = $("msgs");
  box.innerHTML = S.messages.map((m) => `<div class="msg ${m.name === S.name ? "me" : ""}">
      <div class="who">${esc(m.name)}</div><div class="txt">${esc(m.text)}</div>${chip(m.timing)}</div>`).join("");
  box.scrollTop = box.scrollHeight;
}

function renderControls() {
  document.querySelectorAll(".mode").forEach((b) => b.classList.toggle("on", b.dataset.mode === S.settings.mode));
  $("drop").checked = !!S.settings.drop;
  $("reconnect").checked = !!S.settings.reconnect;
  if (document.activeElement !== $("name")) $("name").value = S.name || "";
}

function renderBig(t) {
  if (!t) return;
  if (t.reused) {
    $("bignum").innerHTML = `0<small> ms</small>`;
    $("bigdetail").innerHTML = `<b>Reused the open connection</b>: no handshake needed.<br>
      The delay only happens when a connection is (re)opened.`;
    return;
  }
  $("bignum").innerHTML = `${fmt(t.total_ms)}<small> ms</small>`;
  $("bignum").style.color = t.dropped ? "var(--drop)" : "var(--ink)";
  const segs = t.ch_segments === 1 ? "1 packet" : `${t.ch_segments} packets`;
  if (t.drop && t.ch_segments >= 2 && !t.dropped) $("err").textContent = "Warning: the lost-packet simulation did not fire on this connection.";
  const drop = t.dropped ? `<span class="dropped">packet 2 deliberately dropped</span>, resent ${t.retransmits}&times;`
    : (t.drop && t.ch_segments === 1 ? "nothing to drop: the hello is a single packet" : "no packet lost");
  $("bigdetail").innerHTML = `<b>${LABEL[t.mode]}</b> (${esc(t.group || "?")})<br>
    TCP connect <b>${fmt(t.connect_ms)} ms</b> + TLS handshake <b>${fmt(t.handshake_ms)} ms</b><br>
    Hello message: ${segs}; ${drop}<br>round trip to the server: ${fmt(t.rtt_ms)} ms`;
}

function renderChart() {
  const rows = [];
  for (const m of MODES) for (const d of [false, true]) rows.push({ m, d, v: S.results.filter((r) => r.mode === m && !!r.drop === d && !r.reused).map((r) => r.total_ms) });
  const all = rows.flatMap((r) => r.v);
  const W = 720, L = 190, R = 60, RH = 34, T = 8, H = T + rows.length * RH + 28;
  const maxv = Math.max(300, ...all);
  const step = maxv > 1200 ? 500 : maxv > 600 ? 200 : 100;
  const top = Math.ceil(maxv / step) * step;
  const x = (v) => L + (v / top) * (W - L - R);
  let svg = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="connection times per mode">`;
  for (let v = 0; v <= top; v += step) {
    svg += `<line class="axis" x1="${x(v)}" x2="${x(v)}" y1="${T}" y2="${H - 24}"/>`;
    svg += `<text x="${x(v)}" y="${H - 8}" text-anchor="middle">${v}${v === top ? " ms" : ""}</text>`;
  }
  rows.forEach((r, i) => {
    const y = T + i * RH + RH / 2;
    svg += `<text class="rowlabel" x="8" y="${y + 4}">${LABEL[r.m]}${r.d ? " + lost packet" : ""}</text>`;
    r.v.forEach((v, j) => {
      const jit = ((j * 7919) % 13 - 6) * 1.1;
      svg += `<circle cx="${x(v)}" cy="${y + jit}" r="4.5" fill="${COLOR[r.m]}" fill-opacity="0.55" stroke="#fff" stroke-width="1"><title>${fmt(v)} ms</title></circle>`;
    });
    const md = median(r.v);
    if (md !== null) {
      svg += `<line x1="${x(md)}" x2="${x(md)}" y1="${y - 12}" y2="${y + 12}" stroke="var(--ink)" stroke-width="2.5"/>`;
      svg += `<text class="med" x="${Math.min(x(md) + 6, W - R + 4)}" y="${y - 6}">${fmt(md)}</text>`;
    }
  });
  svg += `</svg>`;
  $("chart").innerHTML = svg;
  let tb = `<tr><th>Mode</th><th>n</th><th>Normal (median)</th><th>n</th><th>Lost packet (median)</th><th>Extra wait</th></tr>`;
  for (const m of MODES) {
    const a = rows.find((r) => r.m === m && !r.d).v, b = rows.find((r) => r.m === m && r.d).v;
    const ma = median(a), mb = median(b);
    const ex = ma !== null && mb !== null ? `+${fmt(Math.max(0, mb - ma))} ms` : "&ndash;";
    tb += `<tr><td><i class="sw" style="display:inline-block;width:10px;height:10px;border-radius:50%;background:${COLOR[m]};margin-right:6px"></i>${LABEL[m]}</td>
      <td>${a.length}</td><td>${ma === null ? "&ndash;" : fmt(ma) + " ms"}</td><td>${b.length}</td>
      <td>${mb === null ? "&ndash;" : fmt(mb) + " ms"}</td><td class="extra">${ex}</td></tr>`;
  }
  $("table").innerHTML = tb;
}

async function send(text, mode, drop, reconnect) {
  $("err").textContent = "";
  try {
    return await api("/api/send", { text, mode, drop, reconnect });
  } catch (e) {
    $("err").textContent = "Could not send: " + e.message;
    return null;
  }
}

function setBusy(b) { busy = b; $("send").disabled = b; $("auto").disabled = b; }

$("compose").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const text = $("text").value.trim();
  if (!text || busy) return;
  setBusy(true);
  const r = await send(text, S.settings.mode, S.settings.drop, S.settings.reconnect);
  if (r) $("text").value = "";
  setBusy(false);
  $("text").focus();
});

document.querySelectorAll(".mode").forEach((b) => b.addEventListener("click", () => saveSettings({ mode: b.dataset.mode })));
$("drop").addEventListener("change", () => saveSettings({ drop: $("drop").checked }));
$("reconnect").addEventListener("change", () => saveSettings({ reconnect: $("reconnect").checked }));
$("name").addEventListener("change", () => saveSettings({ name: $("name").value.trim() }));
$("clear").addEventListener("click", async () => { if (confirm("Clear all measurements?")) await api("/api/clear", {}); });
$("auto").addEventListener("click", async () => {
  if (busy) return;
  setBusy(true);
  for (let i = 1; i <= 5; i++) for (const m of MODES) for (const d of [false, true]) {
    const r = await send(`auto-test ${i}/5`, m, d, true);
    if (!r) { setBusy(false); return; }
  }
  setBusy(false);
});

async function saveSettings(p) {
  try {
    const j = await api("/api/settings", p);
    S.settings = j.settings; S.name = j.name;
  } catch (e) { $("err").textContent = e.message; }
  renderControls();
}

function connectEvents() {
  const es = new EventSource("/api/events");
  es.onmessage = (e) => {
    const ev = JSON.parse(e.data);
    if (ev.type === "message") { S.messages.push(ev.message); renderMessages(); }
    else if (ev.type === "result") {
      if (!ev.result.reused) S.results.push(ev.result);
      renderBig(ev.result); renderChart();
    } else if (ev.type === "status") $("status").textContent = ev.status;
    else if (ev.type === "settings") { S.settings = ev.settings; S.name = ev.name; renderControls(); }
    else if (ev.type === "cleared") { S.results = []; renderChart(); }
    else if (ev.type === "error") $("err").textContent = ev.error;
  };
  es.onerror = () => { $("status").textContent = "lost contact with the VM client (retrying)"; };
  es.onopen = () => load();
}

async function load() {
  const st = await api("/api/state");
  S = { ...S, ...st };
  $("status").textContent = `${st.status} · client: Linux ${st.kernel}, ${st.openssl}`;
  renderControls(); renderMessages(); renderChart();
  const last = [...S.results].reverse()[0];
  if (last) renderBig(last);
}

// ?snapshot renders once without the live event stream (for headless screenshots)
if (location.search.includes("snapshot")) load(); else connectEvents();
