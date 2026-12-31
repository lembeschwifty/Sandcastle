/* SandCastle Console: vanilla JS, zero dependencies.
   One page, two roles. On this computer the per-launch token makes it the
   owner's console. On another device it is a view-only page that pairs with
   a code; that server has no control routes at all.

   Everything shown is set as text, never as HTML: machine names, run output
   and report origins can be chosen by the code being contained. */
"use strict";

/* ---- small tools ---------------------------------------------------------- */
const token = new URLSearchParams(location.search).get("token") || "";
const app = document.getElementById("app");
let live = null;          // latest /api/live payload
let current = "overview";
let onLive = null;        // called with every fresh payload

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  Object.entries(props || {}).forEach(([k, v]) => {
    if (v === null || v === undefined || v === false) return;
    if (k.startsWith("on")) el.addEventListener(k.slice(2), v);
    else if (k === "class") el.className = v;
    else if (k in el && typeof v !== "string") el[k] = v;
    else el.setAttribute(k, v === true ? "" : v);
  });
  el.append(...kids.flat().filter((c) => c !== null && c !== undefined && c !== false));
  return el;
}
function s(tag, props, ...kids) {
  const el = document.createElementNS("http://www.w3.org/2000/svg", tag);
  Object.entries(props || {}).forEach(([k, v]) => el.setAttribute(k, v));
  el.append(...kids);
  return el;
}
async function api(path, body) {
  const res = await fetch(path, {
    method: body === undefined ? "GET" : "POST",
    headers: Object.assign({}, token && { "X-Sandcastle-Token": token },
      body !== undefined && { "Content-Type": "application/json" }),
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const data = await res.json().catch(() => ({}));
  data.httpStatus = res.status;
  return data;
}
const note = (kind, ...text) => h("p", { class: "note " + kind, role: "status" }, ...text);
const head = (title, lede) => h("header", {}, h("h1", {}, title), lede && h("p", { class: "lede" }, lede));
const isNum = (n) => typeof n === "number";
const pct = (n) => isNum(n) ? Math.round(n) + "%" : "No reading";
function size(bytes) {
  const gb = bytes / 2 ** 30;
  return gb >= 1000 ? (gb / 1024).toFixed(1) + " TB" : (gb < 10 ? gb.toFixed(1) : Math.round(gb)) + " GB";
}
function span(sec) {
  if (sec < 60) return Math.round(sec) + " s";
  if (sec < 3600) return Math.floor(sec / 60) + " min";
  if (sec < 86400) return Math.floor(sec / 3600) + " h";
  const d = Math.floor(sec / 86400);
  return d + (d === 1 ? " day" : " days");
}
const plural = (n, one, many) => n + " " + (n === 1 ? one : many || one + "s");

/* split a command line into arguments; quotes are honored */
function splitArgs(line) {
  const out = [];
  let cur = "", quote = null, has = false;
  for (const c of line) {
    if (quote) { if (c === quote) quote = null; else cur += c; }
    else if (c === '"' || c === "'") { quote = c; has = true; }
    else if (/\s/.test(c)) { if (cur || has) { out.push(cur); cur = ""; has = false; } }
    else cur += c;
  }
  if (cur || has) out.push(cur);
  return out;
}

/* ---- the beach ------------------------------------------------------------- */
function swell(cls, height, amp) {
  // One wave is 200 px, so sliding by 200 px loops without a seam.
  let d = "M0 " + amp;
  for (let x = 0; x < 3200; x += 200) d += "q50 " + -amp + " 100 0t100 0";
  return s("svg", { class: "swell " + cls, viewBox: "0 0 3200 " + height, preserveAspectRatio: "none", "aria-hidden": "true" },
    s("path", { d: d + "V" + height + "H0Z" }));
}
function cloud(cls) {
  return s("svg", { class: "cloud " + cls, width: 130, height: 44, viewBox: "0 0 130 44" },
    s("path", { d: "M14 44a14 14 0 0 1 4-27 24 24 0 0 1 44-6 18 18 0 0 1 29 8 13 13 0 0 1 24 25z" }));
}
function parasol() {
  return s("svg", { class: "props", width: 150, height: 118, viewBox: "0 0 150 118" },
    s("path", { class: "pole", d: "M78 18L92 104", "stroke-width": 4, "stroke-linecap": "round" }),
    s("path", { fill: "#e4573d", d: "M8 62C8 28 40 6 76 8c30 1 54 18 60 38z" }),
    s("path", { fill: "#fff6e2", d: "M30 58C34 32 52 12 76 8c-8 14-10 30-8 46zM95 51c0-16-6-32-19-43 22 4 38 20 43 40z" }),
    s("path", { fill: "#1f8a99", d: "M18 100l54-7 14 12-58 9z" }), s("path", { fill: "#fff6e2", d: "M32 98l9-1 15 12-10 2z" }));
}
function pail() {
  return s("svg", { class: "pail", viewBox: "0 0 132 84", "aria-hidden": "true" },
    s("path", { fill: "none", stroke: "#8a3524", "stroke-width": 3, d: "M34 30a24 22 0 0 1 48 0" }),
    s("path", { fill: "#e4573d", d: "M30 30h56l-7 52H37z" }), s("path", { fill: "#fff6e2", d: "M32 44h52l-1.5 10h-49z" }),
    s("path", { stroke: "#8a6a3a", "stroke-width": 4, "stroke-linecap": "round", d: "M118 14L106 56" }),
    s("path", { fill: "#1f8a99", d: "M99 53l14 4-4 22c-8 4-16 1-17-5z" }));
}
/* Sunrise and sunset are taken as 6 and 20; the page has no location. */
function setTime() {
  const now = new Date(), hour = now.getHours() + now.getMinutes() / 60;
  const night = hour < 5.5 || hour >= 20.5;
  document.documentElement.dataset.time = night ? "night" : hour < 8 ? "dawn" : hour < 17.5 ? "day" : "dusk";
  const across = night ? ((hour + 24 - 20.5) % 24) / 9 : (hour - 5.5) / 15;
  document.querySelectorAll(".orb").forEach((o) => {
    o.style.left = 8 + 84 * across + "%";
    o.style.top = 175 - 135 * Math.sin(Math.PI * across) + "px";
  });
}
function beach() {
  const stars = s("svg", { class: "stars" });
  for (let i = 0; i < 40; i++) stars.append(s("circle", { cx: (i * 61.8) % 100 + "%", cy: (i * 37.3) % 100 + "%", r: i % 4 ? 0.8 : 1.4 }));
  const scene = h("div", { class: "scene", "aria-hidden": "true" }, stars, h("div", { class: "orb" }), cloud("a"), cloud("b"),
    h("div", { class: "sea" }, swell("far", 150, 7), swell("mid", 110, 8)),
    h("div", { class: "beach-sand" }), h("div", { class: "wash" }, h("div", {}, swell("foam", 64, 12), swell("near", 64, 12))), parasol());
  scene.querySelector(".mid").style.height = "110px";
  scene.querySelector(".mid").style.bottom = "0";
  return scene;
}

/* ---- overview ------------------------------------------------------------- */
function tower(m, tallest, isNew) {
  // Height is memory, against the largest machine. Windows are processors.
  const cols = m.vcpus > 12 ? 4 : m.vcpus > 4 ? 3 : 2;
  const w = cols * 18 + 18;
  const lights = Math.min(m.vcpus || 0, 32);
  const need = Math.ceil(lights / cols) * 16 + 34;
  const tall = Math.max(need, 56, m.memory_mb ? 170 * m.memory_mb / tallest : 0);
  const top = 26, H = top + tall, merlon = w / 5;
  let d = "M1 " + H + "V" + top;
  for (let i = 0; i < 5; i++) d += "H" + (1 + merlon * (i + 1) - (i === 4 ? 2 : 0)) + (i < 4 ? "V" + (i % 2 ? top : top + 8) : "");
  d += "V" + H + "Z";
  const svg = s("svg", { width: w, height: H, viewBox: "0 0 " + w + " " + H, "aria-hidden": "true" });
  if (m.running) {
    svg.append(s("path", { class: "pole", d: "M" + w / 2 + " " + (top + 8) + "V2" }),
      s("path", { class: "flag", d: "M" + w / 2 + " 2l16 5-16 5z" }));
  }
  svg.append(s("path", { class: "body", d: d }), s("path", { class: "shade", d: "M" + w * .8 + " " + (top + 10) + "H" + (w - 1) + "V" + H + "H" + w * .8 + "Z" }));
  for (let i = 0; i < lights; i++) {
    svg.append(s("rect", { class: "win", rx: 1, width: 7, height: 9,
      x: 14.5 + (i % cols) * 18, y: top + 20 + Math.floor(i / cols) * 16 }));
  }
  if (!lights) svg.append(s("path", { class: "win", d: "M" + (w / 2 - 8) + " " + H + "v-16a8 8 0 0 1 16 0v16z" }));
  const facts = [m.memory_mb && size(m.memory_mb * 2 ** 20), m.running && isNum(m.cpu_percent) && m.cpu_percent + "% CPU"].filter(Boolean);
  return h("li", { class: "tower" + (m.running ? "" : " off") + (isNew ? " new" : "") },
    h("div", { class: "plate", title: m.name }, h("b", {}, m.name), m.kind + ", " + m.state.toLowerCase(),
      facts.length ? h("div", {}, facts.join(", ")) : null), svg);
}

/* The parasol shows only where it has clear sand. */
function fitParasol(sky) {
  const props = sky.querySelector(".props"), last = sky.querySelector(".tower:last-child") || sky.querySelector(".pail");
  if (!last) return;
  const room = sky.getBoundingClientRect().right - last.getBoundingClientRect().right;
  props.style.visibility = room > 190 ? "visible" : "hidden";
}
const known = new Set();      // machines already drawn; new ones rise from the sand
function drawShore(shore, d) {
  const key = JSON.stringify([d.machines, d.machines_ready, d.machine_notes]);
  if (shore.dataset.key === key) return;
  shore.dataset.key = key;
  if (!d.machines.length) {
    shore.replaceChildren(h("div", { class: "beach" }, h("div", {},
      h("h2", {}, d.machines_ready ? "No machines on this computer yet" : "Looking for machines…"),
      d.machine_notes.map((n) => h("p", { class: "muted" }, n))), pail()));
    return;
  }
  const tallest = Math.max(1, ...d.machines.map((m) => m.memory_mb || 0));
  const scroll = shore.firstChild ? shore.firstChild.scrollLeft : 0;
  shore.replaceChildren(h("ul", { class: "towers", "aria-label": "Machines", tabindex: "0" }, d.machines.map((m) => tower(m, tallest, !known.has(m.id)))));
  d.machines.forEach((m) => known.add(m.id));
  shore.firstChild.scrollLeft = scroll;
}

const SLOTS = 150;
function layer(name) {
  const value = h("strong", {}, "…"), left = h("span"), right = h("span");
  const tip = h("div", { class: "tip", hidden: true });
  const svg = s("svg", { viewBox: "0 0 100 100", preserveAspectRatio: "none", "aria-hidden": "true" });
  const plot = h("div", { class: "plot" }, svg, h("div", { class: "cap" }, left, right), tip);
  let points = [], step = 2, hover = null;
  function draw() {
    const n = points.length, x = (i) => 100 * (SLOTS - n + i) / (SLOTS - 1);
    svg.replaceChildren(s("path", { class: "base", d: "M0 100H100" }));
    // gaps stay gaps: a missing reading is not a zero
    let seg = [];
    const flush = () => {
      if (seg.length > 1) {
        const line = seg.map((i) => x(i).toFixed(2) + " " + (100 - points[i]).toFixed(2)).join("L");
        svg.append(s("path", { class: "area", d: "M" + x(seg[0]) + " 100L" + line + "L" + x(seg[seg.length - 1]) + " 100Z" }),
          s("path", { class: "trace", d: "M" + line }));
      }
      seg = [];
    };
    points.forEach((v, i) => { if (isNum(v)) seg.push(i); else flush(); });
    flush();
    tip.hidden = hover === null;
    if (hover === null) return;
    const i = Math.round(hover * (SLOTS - 1)) - (SLOTS - n);
    if (i < 0 || !isNum(points[i])) { tip.hidden = true; return; }
    svg.append(s("path", { class: "hair", d: "M" + x(i) + " 0V100" }));
    const ago = (n - 1 - i) * step;
    tip.replaceChildren(h("b", {}, pct(points[i])), ago ? " " + (ago < 60 ? ago + " s" : (ago / 60).toFixed(1) + " min") + " ago" : " now");
    tip.style.left = Math.min(88, Math.max(12, x(i))) + "%";
  }
  plot.addEventListener("pointermove", (e) => {
    const r = plot.getBoundingClientRect();
    hover = Math.min(1, Math.max(0, (e.clientX - r.left) / r.width)); draw();
  });
  plot.addEventListener("pointerleave", () => { hover = null; draw(); });
  return {
    el: h("div", { class: "layer" }, h("div", { class: "fig" }, value, name), plot),
    set(now, history, interval, a, b) {
      value.textContent = isNum(now) ? pct(now) : "—";
      left.textContent = a || ""; right.textContent = b || "";
      points = history; step = interval; draw();
    },
  };
}
function meterLayer(name) {
  const value = h("strong", {}, "…"), fill = h("i"), left = h("span"), right = h("span");
  return {
    el: h("div", { class: "layer" }, h("div", { class: "fig" }, value, name),
      h("div", { class: "plot" }, h("div", { class: "meter", "aria-hidden": "true" }, fill), h("div", { class: "cap" }, left, right))),
    set(used, total) {
      const p = total ? 100 * used / total : null;
      value.textContent = p === null ? "—" : pct(p);
      fill.style.width = (p || 0) + "%";
      left.textContent = total ? size(used) + " used" : "No reading";
      right.textContent = total ? size(total - used) + " free" : "";
    },
  };
}

function runResult(r) {
  if (r.status === "running") return h("span", {}, "Running");
  if (r.returncode === 0) return h("span", { class: "good" }, "Finished");
  return h("span", { class: "bad" }, r.returncode === 78 ? "Network attempt" : "Failed (" + r.returncode + ")");
}
const clock = (t) => new Date(t * 1000).toLocaleTimeString([], { hour: "numeric", minute: "2-digit" });

function overview() {
  const title = h("h1"), sub = h("p", { class: "lede" });
  const sharing = h("div");
  const shore = h("div"), sky = h("div", { class: "sky" }, beach(), shore);
  const cpu = layer("Processor"), mem = layer("Memory"), gpu = layer("Graphics"), disk = meterLayer("Storage");
  const blocked = h("div"), runs = h("div");
  const body = h("tbody");
  new ResizeObserver(() => fitParasol(sky)).observe(sky);
  onLive = (d) => {
    const host = d.host, hist = d.history;
    title.textContent = host.name;
    sub.textContent = [host.os, isNum(host.uptime_s) && "up " + span(host.uptime_s)].filter(Boolean).join(", ");
    if (d.lan) {
      sharing.replaceChildren(h("button", { class: "link", onclick: () => go("share") },
        !d.lan.on ? "Not shared on the network" : d.lan.devices.length
          ? "Shared with " + plural(d.lan.devices.length, "device") : "Shared, no devices paired yet"));
    } else sharing.replaceChildren(h("span", { class: "muted" }, "View only"));
    drawShore(shore, d);
    fitParasol(sky);
    setTime();
    sky.style.setProperty("--tide", String((host.cpu_percent || 0) / 100));
    cpu.set(host.cpu_percent, hist.cpu, hist.interval_s, host.cpu_name, host.cpu_count && plural(host.cpu_count, "thread"));
    const m = host.memory, g = host.gpu;
    mem.set(m && 100 * m.used / m.total, hist.memory, hist.interval_s, m ? size(m.used) + " used" : "No reading", m && size(m.total - m.used) + " free");
    gpu.set(g && g.percent, hist.gpu, hist.interval_s, g && g.names.length ? g.names.join(", ") : "No graphics reading",
      g && isNum(g.memory_used) ? size(g.memory_used) + " in use" : "");
    disk.set(host.disk && host.disk.used, host.disk && host.disk.total);
    blocked.replaceChildren(d.blocked === null
      ? h("p", { class: "empty" }, "The last run's report can't be read.")
      : h("p", { class: "figure" }, String(d.blocked)),
    h("p", { class: "muted" }, "stopped in the last sandbox run"),
    d.role === "owner" && d.blocked ? h("p", {}, h("button", { class: "link", onclick: () => go("blocked") }, "See what tried")) : "");
    runs.replaceChildren(d.runs.length ? h("ul", { class: "rows" }, d.runs.slice(0, 6).map((r) =>
      h("li", {}, r.cmd ? h("span", { class: "mono" }, r.cmd.join(" ")) : h("span", {}, "Run at " + clock(r.started)), runResult(r))))
      : h("p", { class: "empty" }, "Nothing has run since Sandcastle started."));
    body.replaceChildren(...[["Processor", hist.cpu], ["Memory", hist.memory], ["Graphics", hist.gpu]].map(([name, all]) => {
      const v = all.filter(isNum);
      const cell = (n) => h("td", { class: "n" }, v.length ? pct(n) : "—");
      return h("tr", {}, h("th", { scope: "row" }, name), cell(v[v.length - 1]), cell(Math.min(...v)),
        cell(v.reduce((a, b) => a + b, 0) / v.length), cell(Math.max(...v)));
    }));
  };
  return h("div", { class: "page" },
    h("div", { class: "top" }, h("header", {}, title, sub), sharing),
    h("div", { class: "over" },
      h("div", {},
        h("section", { class: "section", "aria-label": "Machines and computer load" }, sky, h("div", {}, cpu.el, mem.el, gpu.el, disk.el)),
        h("details", { class: "details" }, h("summary", {}, "Last five minutes as a table"),
          h("table", { class: "table" }, h("thead", {}, h("tr", {}, h("th", {}, "Load"),
            ["Now", "Lowest", "Average", "Highest"].map((t) => h("th", { class: "n", scope: "col" }, t)))), body))),
      h("div", { class: "side" },
        h("section", {}, h("h2", {}, "Network attempts"), blocked),
        h("section", {}, h("h2", {}, "Recent runs"), runs))));
}

/* ---- run ------------------------------------------------------------------ */
const EXAMPLES = [
  ["Say hello", "echo hello world"],
  ["Try to reach the internet", "python3 -c \"import socket; socket.create_connection(('93.184.216.34', 80), timeout=2)\""],
  ["Install a package that wasn't approved", "pip install requests"],
];
let watching = 0;
function runPage() {
  const input = h("input", { class: "mono", "aria-label": "Command", placeholder: "python3 build.py", spellcheck: "false", autocomplete: "off" });
  const start = h("button", { class: "btn main", type: "submit" }, "Run in sandbox");
  const out = h("pre", { class: "out", tabindex: "0", "aria-label": "Output" }, "Output appears here.");
  const result = h("div");
  const support = live && live.sandbox;
  if (support && !support.ok) { start.disabled = true; input.disabled = true; }
  async function submit(e) {
    e.preventDefault();
    const cmd = splitArgs(input.value);
    if (!cmd.length) { result.replaceChildren(note("no", "Type a command first.")); return; }
    const mine = ++watching;
    result.replaceChildren(); out.textContent = "Starting…"; start.disabled = true;
    try {
      const r = await api("/api/run", { cmd: cmd });
      if (!r.ok) { out.textContent = ""; result.replaceChildren(note("no", r.error || "The run didn't start.")); return; }
      while (mine === watching && out.isConnected) {
        const run = await api("/api/runs/" + r.run_id);
        out.textContent = run.output || (run.status === "done" ? "The command printed nothing." : "Running…");
        if (run.status === "done") {
          const code = run.returncode;
          result.replaceChildren(note(code === 0 ? "ok" : "no", code === 0 ? "Finished."
            : code === 78 ? "Stopped: the command tried to reach the network, and the rules say that fails the run."
              : "The command ended with exit code " + code + "."));
          break;
        }
        await new Promise((ok) => setTimeout(ok, 600));
      }
    } catch (err) {
      result.replaceChildren(note("no", "Sandcastle stopped answering. Check that it's still running."));
    } finally { start.disabled = false; }
  }
  return h("div", { class: "page" },
    head("Run a command", "It runs with no network, under the rules you set. Anything it tries to reach is stopped and recorded."),
    support && !support.ok ? note("no", "Sandboxes only run on Linux for now, so this computer can't start one. The rest of the dashboard works.") : null,
    h("form", { class: "bar", onsubmit: submit }, input, start),
    support && support.ok ? h("div", { class: "bar" }, h("span", { class: "muted" }, "Examples:"),
      EXAMPLES.map(([label, cmd]) => h("button", { class: "link", type: "button", onclick: () => { input.value = cmd; input.focus(); } }, label))) : null,
    out, result);
}

/* ---- virtual machine (ADR-013) --------------------------------------------- */
let vmStream = null;
function vmDetach() { if (vmStream) { vmStream.close(); vmStream = null; } }
function vmPage() {
  const state = h("p", { class: "figure" }), facts = h("p", { class: "muted" }), ssh = h("div"), result = h("div");
  const start = h("button", { class: "btn main", onclick: () => act("/api/vm/start", "Starting. This can take a moment…") }, "Start");
  const stop = h("button", { class: "btn", onclick: () => act("/api/vm/stop", "Stopping…") }, "Stop");
  const out = h("pre", { class: "out", tabindex: "0", "aria-label": "Machine console" }, "Open the console to see the machine's login prompt.");
  const input = h("input", { class: "mono", "aria-label": "Type into the machine", placeholder: "Type here; Enter sends", autocomplete: "off", autocapitalize: "off", spellcheck: "false" });
  const send = h("button", { class: "btn", type: "submit" }, "Send");
  const open = h("button", { class: "btn main", onclick: () => vmStream ? detach() : attach() }, "Open console");
  const ctrlC = h("button", { class: "btn", onclick: () => type("\x03") }, "Send Ctrl-C");
  const controls = h("div", { class: "page" }), off = h("div");
  let busy = false, vm = { enabled: false, running: false };

  function paint() {
    controls.hidden = !vm.enabled; off.hidden = vm.enabled;
    if (!vm.enabled) {
      off.replaceChildren(h("p", { class: "lede" }, "No virtual machine is set up. Add a \"vm\" section with a disk image to sandcastle.json to turn it on; the README shows an example."),
        vm.note && !vm.note.startsWith("no enabled") ? note("no", vm.note) : "");
      return;
    }
    const c = vm.config;
    state.textContent = vm.running ? "Running" : "Stopped";
    facts.textContent = [plural(c.cpus, "processor"), size(c.memory_mb * 2 ** 20) + " memory", { user: "sealed network, ssh login only", internet: "open network: can reach the internet and this computer" }[c.network] || "no network",
      vm.running && (vm.kvm ? "hardware speed" : "software emulation: for trusted guests only"), vm.running && isNum(vm.uptime_s) && "up " + span(vm.uptime_s)].filter(Boolean).join(", ");
    if (ssh.textContent !== (vm.ssh_command || "")) ssh.replaceChildren(vm.ssh_command ? h("pre", {}, vm.ssh_command) : "");
    start.disabled = busy || vm.running; stop.disabled = busy || !vm.running;
    open.disabled = !vm.running && !vmStream;
    input.disabled = send.disabled = ctrlC.disabled = !vmStream;
    open.textContent = vmStream ? "Close console" : "Open console";
  }
  async function act(path, wait) {
    busy = true; paint(); result.replaceChildren(h("p", { class: "muted", role: "status" }, wait));
    try {
      const r = await api(path, {});
      result.replaceChildren(!r.ok ? note("no", r.error || "That didn't work.") : r.refused ? note("no", r.note) : "");
      const now = await api("/api/vm");
      if (now.httpStatus === 200) vm = live.vm = now;
      if (!vm.running && vmStream) detach();
    } catch (e) { result.replaceChildren(note("no", "Sandcastle stopped answering. Check that it's still running.")); }
    busy = false; paint();
  }
  async function type(text) {
    try {
      const r = await api("/api/vm/console/input", { text: text });
      if (!r.ok) result.replaceChildren(note("no", r.error || "The machine didn't take that."));
    } catch (e) { result.replaceChildren(note("no", "Sandcastle stopped answering. Check that it's still running.")); }
  }
  function print(text) {
    const follow = out.scrollTop + out.clientHeight >= out.scrollHeight - 48;   // don't fight someone reading back
    out.append(text);
    if (follow) out.scrollTop = out.scrollHeight;
  }
  function attach() {
    const stream = vmStream = new EventSource("/api/vm/console/stream?token=" + encodeURIComponent(token));
    let dec;
    // The server sends its whole buffer on every connect, so a reconnect starts clean.
    stream.onopen = () => { out.textContent = ""; dec = new TextDecoder(); };
    stream.onmessage = (e) => print(dec.decode(Uint8Array.from(atob(e.data), (c) => c.charCodeAt(0)), { stream: true }));
    stream.addEventListener("closed", () => { print("\n[The console closed.]\n"); if (vmStream === stream) { vmDetach(); paint(); } });
    stream.onerror = () => { if (stream.readyState === EventSource.CLOSED && vmStream === stream) { vmDetach(); print("\n[The console couldn't open.]\n"); paint(); } };
    paint(); input.focus();
  }
  function detach() { vmDetach(); api("/api/vm/console/detach", {}).catch(() => {}); print("\n[Console closed.]\n"); paint(); }

  controls.append(h("section", {}, state, facts), h("div", { class: "bar" }, start, stop), result,
    h("section", {}, h("h2", {}, "Console"), h("div", { class: "page" }, h("div", { class: "bar" }, open, ctrlC), out,
      h("form", { class: "bar", onsubmit: (e) => { e.preventDefault(); type(input.value + "\n"); input.value = ""; } }, input, send))), ssh);
  onLive = (d) => { if (!busy) { vm = d.vm || vm; paint(); } };
  return h("div", { class: "page" }, head("Virtual machine", "A separate computer with its own kernel, for code you trust least. Log in through the console, or with SSH from this computer."), off, controls);
}

/* ---- blocked attempts ----------------------------------------------------- */
async function blockedPage() {
  const r = await api("/api/report");
  const sum = r.summary;
  if (!sum) throw new Error(r.error || "The report can't be read.");
  const table = (title, rows) => h("table", { class: "table" },
    h("thead", {}, h("tr", {}, h("th", { scope: "col" }, title), h("th", { class: "n", scope: "col" }, "Attempts"))),
    h("tbody", {}, rows.map(([k, n]) => h("tr", {}, h("td", { class: "mono" }, k), h("td", { class: "n" }, String(n))))));
  const sorted = (o) => Object.entries(o).sort((a, b) => b[1] - a[1]);
  return h("div", { class: "page" },
    head("Blocked attempts", sum.count ? plural(sum.count, "network attempt") + " stopped during the last sandbox run."
      : "Nothing tried to reach the network during the last sandbox run."),
    sum.count ? h("div", { class: "split" },
      h("div", { class: "page" }, table("Where it came from", sorted(sum.by_origin)), table("Kind", sorted(sum.by_kind)),
        h("div", {}, h("h2", {}, "What it tried to reach"), h("ul", { class: "rows" }, sum.targets.slice(0, 20).map((t) => h("li", {}, h("span", { class: "mono" }, t), h("span")))))),
      h("div", {}, h("h2", {}, "If the code needs this"),
        h("ul", { class: "rows" }, [["Approve the package", "Download it on the Packages page before the run."],
          ["Copy it in", "Put the file or module in the work folder."],
          ["Fake it", "Run a local stand-in for the service inside the sandbox."]]
          .map(([a, b]) => h("li", {}, h("div", {}, h("b", {}, a), h("div", { class: "muted" }, b)), h("span")))))) : null);
}

/* ---- packages ------------------------------------------------------------- */
function packagesPage() {
  const tool = h("select", {}, h("option", { value: "pip" }, "Python (pip)"), h("option", { value: "npm" }, "Node (npm)"));
  const names = h("input", { class: "mono", placeholder: "requests numpy", autocomplete: "off", spellcheck: "false" });
  const who = h("input", { autocomplete: "name" });
  const result = h("div"), checked = h("div");
  const button = h("button", { class: "btn main", type: "submit" }, "Approve and download");
  const field = (label, input, hint) => h("label", { class: "field" }, label, input, hint && h("small", {}, hint));
  return h("div", { class: "page" },
    head("Packages", "Sandboxes can't download anything. Packages you approve here are saved first, with a fingerprint of each file, and used offline."),
    h("form", { class: "form", onsubmit: async (e) => {
      e.preventDefault();
      button.disabled = true; result.replaceChildren(h("p", { class: "muted" }, "Downloading…"));
      try {
        const r = await api("/api/fetch", { tool: tool.value, packages: names.value.split(/\s+/).filter(Boolean), approved_by: who.value });
        result.replaceChildren(r.ok ? note("ok", "Downloaded " + plural(r.manifest.entries.length, "file") + ".")
          : note("no", r.gate ? "Enter your name to approve the download." : r.error || "The download failed."));
        if (r.ok) result.append(h("ul", { class: "rows" }, r.manifest.entries.map((f) =>
          h("li", {}, h("span", { class: "mono" }, f.file), h("span", { class: "mono", title: f.sha256 }, String(f.sha256).slice(0, 12))))));
      } catch (err) { result.replaceChildren(note("no", "Sandcastle stopped answering. Check that it's still running.")); }
      button.disabled = false;
    } }, field("Source", tool), field("Packages", names, "Separate names with spaces."),
    field("Approved by", who, "Your name is recorded with the download."), h("div", {}, button), result),
    h("section", {}, h("h2", {}, "Check saved packages"),
      h("p", { class: "lede" }, "Compares every saved file with the fingerprint recorded when it was downloaded."),
      h("p", { class: "bar" }, h("button", { class: "btn", onclick: async () => {
        const r = await api("/api/verify-cache", {});
        checked.replaceChildren(r.ok ? note("ok", "Every file matches.") : note("no", (r.problems || [r.error]).join("; ")));
      } }, "Check files")), checked));
}

/* ---- rules ---------------------------------------------------------------- */
const LIMITS = [["processes", "Processes"], ["open_files", "Open files"], ["memory_mb", "Memory (MB)"],
  ["file_size_mb", "File size (MB)"], ["cpu_seconds", "CPU time (s)"], ["core_mb", "Core dump (MB)"]];
async function rulesPage() {
  const r = await api("/api/spec");
  if (!r.spec) throw new Error(r.error || "The rules file can't be read.");
  const spec = r.spec, net = spec.network || {}, limits = spec.limits || {}, gpu = spec.gpu || {};
  const field = (label, input, hint) => h("label", { class: "field" }, label, input, hint && h("small", {}, hint));
  const check = (label, on, hint) => {
    const input = h("input", { type: "checkbox", checked: !!on });
    return { input, el: h("label", { class: "check" }, input, h("span", {}, label), hint && h("small", {}, hint)) };
  };
  const pick = (value, options) => {
    const el = h("select", {}, options.map(([v, t]) => h("option", { value: v }, t)));
    el.value = value; return el;
  };
  const folder = h("input", { class: "mono", value: spec.workdir || "." });
  const mode = pick(net.mode || "off", [["off", "No network at all"], ["loopback", "Only talk to itself (127.x)"]]);
  const strict = check("Fail the run on any network attempt", net.strict);
  const native = check("Name the program behind each attempt", (spec.attribution || {}).native, "Covers compiled programs as well as Python. Needs Linux 5.0 or newer.");
  const mounts = h("textarea", { rows: "3", placeholder: "./data -> /data", spellcheck: "false" });
  mounts.value = ((spec.filesystem || {}).mounts || []).map((m) => m.host + " -> " + m.to + (m.mode === "rw" ? " rw" : "")).join("\n");
  const cards = ["amd", "nvidia"].map((v) => {
    const c = check(v === "amd" ? "AMD graphics" : "NVIDIA graphics", gpu[v]);
    const level = pick((gpu[v] && gpu[v].profile) || "compute", [["compute", "Computing only"], ["full", "Computing and display"]]);
    level.setAttribute("aria-label", v.toUpperCase() + " access");
    c.el.append(level);
    const sync = () => { level.hidden = !c.input.checked; };
    c.input.addEventListener("change", sync); sync();
    return { v, c, level };
  });
  const lim = LIMITS.map(([k, label]) => [k, h("input", { type: "number", min: "0", value: isNum(limits[k]) ? String(limits[k]) : "" }), label]);
  const preview = h("pre"), result = h("div");
  function build() {
    const next = JSON.parse(JSON.stringify(spec));   // keep keys this form doesn't show
    next.workdir = folder.value || ".";
    next.network = { mode: mode.value, strict: strict.input.checked };
    next.filesystem = { mounts: mounts.value.split("\n").map((l) => l.trim()).filter(Boolean).map((l) => {
      const m = l.match(/^(.+?)\s*->\s*(\S+)(\s+rw)?$/);
      if (!m) throw new Error("This folder line isn't in the form \"folder -> /target\": " + l);
      return { host: m[1], to: m[2], mode: m[3] ? "rw" : "ro" };
    }) };
    next.limits = {};
    lim.forEach(([k, el]) => { if (el.value !== "") next.limits[k] = Number(el.value); });
    delete next.gpu; delete next.attribution;
    cards.forEach(({ v, c, level }) => { if (c.input.checked) (next.gpu = next.gpu || {})[v] = { profile: level.value }; });
    if (native.input.checked) next.attribution = { native: true };
    return next;
  }
  const refresh = () => { try { preview.textContent = JSON.stringify(build(), null, 2); } catch (e) { preview.textContent = e.message; } };
  const form = h("form", { class: "form", oninput: refresh, onsubmit: async (e) => {
    e.preventDefault();
    try {
      const saved = await api("/api/spec", { spec: build() });
      result.replaceChildren(saved.ok ? note("ok", "Saved. The next run uses these rules.") : note("no", saved.error || "The rules weren't saved."));
    } catch (err) { result.replaceChildren(note("no", err.message)); }
  } },
  h("fieldset", {}, h("legend", {}, "Network"), field("Access", mode), strict.el, native.el),
  h("fieldset", {}, h("legend", {}, "Folders"), field("Work folder", folder, "The one place a run can write to."),
    field("Extra folders", mounts, "One per line. Read-only unless the line ends in rw.")),
  h("fieldset", {}, h("legend", {}, "Graphics"), h("p", { class: "muted" }, "A run with graphics access can reach this computer's memory through the card. Turn it on for code you trust."), cards.map((c) => c.c.el)),
  h("fieldset", {}, h("legend", {}, "Limits"), h("div", { class: "trio" }, lim.map(([, el, label]) => field(label, el)))),
  h("div", {}, h("button", { class: "btn main", type: "submit" }, "Save rules")), result);
  refresh();
  return h("div", { class: "page" }, head("Rules", "What a sandbox may use. These apply to every run."),
    h("div", { class: "split" }, form, h("div", {}, h("h2", {}, "sandcastle.json"), preview)));
}

/* ---- health --------------------------------------------------------------- */
async function healthPage() {
  const r = await api("/api/overview");
  const p = r.probes || { status: "unsupported", probes: [] };
  const WORDS = { PASS: ["good", "Works"], WARN: ["muted", "Not available"], DEGRADED: ["muted", "Fallback"], FAIL: ["bad", "Fails"] };
  const lede = p.status === "unsupported" ? "Sandboxes only run on Linux for now, so there is nothing to check on this computer."
    : p.status === "running" ? "Checking what this computer supports…"
      : p.ok ? "This computer can run sandboxes." : "This computer can't run sandboxes until the failures below are fixed.";
  if (p.status === "running") setTimeout(() => { if (current === "health") go("health"); }, 1200);
  return h("div", { class: "page" }, head("Sandbox checks", lede),
    p.probes.length ? h("ul", { class: "rows" }, p.probes.map((x) => {
      const [cls, word] = WORDS[x.status] || ["muted", x.status];
      return h("li", {}, h("div", {}, h("b", {}, x.name), h("div", { class: "muted" }, x.detail)), h("span", { class: cls }, word));
    })) : null,
    p.status === "done" ? h("p", {}, h("button", { class: "btn", onclick: async () => { await api("/api/probes", {}); go("health"); } }, "Check again")) : null);
}

/* ---- sharing -------------------------------------------------------------- */
function qrImage(text) {
  const grid = qrMatrix(text);
  if (!grid) return null;
  const d = grid.map((row, y) => row.map((on, x) => on ? "M" + x + " " + y + "h1v1h-1z" : "").join("")).join("");
  return h("div", { class: "qr", role: "img", "aria-label": "QR code that opens and pairs this dashboard" },
    s("svg", { viewBox: "0 0 " + grid.length + " " + grid.length, "shape-rendering": "crispEdges" }, s("path", { d: d })));
}
function sharePage() {
  const area = h("div", { class: "page" }), error = h("div");
  let drawn = "";
  async function send(body) {
    try {
      const r = await api("/api/lan", body);
      error.replaceChildren(r.ok ? "" : note("no", r.error || "That didn't work."));
      if (r.lan) { live.lan = r.lan; draw(r.lan); }
    } catch (e) { error.replaceChildren(note("no", "Sandcastle stopped answering. Check that it's still running.")); }
  }
  function draw(lan) {
    const key = JSON.stringify([lan.on, lan.url, lan.code, lan.devices.map((d) => [d.label, d.address, Math.floor(d.seen_s_ago / 15)])]);
    if (key === drawn) return;
    drawn = key;
    if (!lan.on) {
      area.replaceChildren(h("p", {}, h("button", { class: "btn main", onclick: () => send({ on: true }) }, "Share on this network")),
        h("p", { class: "muted" }, "Windows may ask about its firewall the first time. Allow private networks only."));
      return;
    }
    area.replaceChildren(
      h("div", { class: "share" }, qrImage(lan.url + "#code=" + lan.code),
        h("div", { class: "page" }, h("p", {}, "Scan this with a phone, or open ", h("b", { class: "mono" }, lan.url), " and enter the code."),
          h("p", { class: "code" }, lan.code.slice(0, 4) + "-" + lan.code.slice(4)))),
      h("div", { class: "bar" }, h("button", { class: "btn", onclick: () => send({ on: false }) }, "Stop sharing"),
        h("button", { class: "btn", onclick: () => send({ reset: true }) }, "Unpair all and change code")),
      h("section", {}, h("h2", {}, "Paired devices"), lan.devices.length
        ? h("ul", { class: "rows" }, lan.devices.map((d) => h("li", {}, h("span", {}, d.label + " at " + d.address),
          h("span", { class: "muted" }, d.seen_s_ago < 15 ? "Watching now" : "Seen " + span(d.seen_s_ago) + " ago"))))
        : h("p", { class: "empty" }, "No devices yet.")));
  }
  onLive = (d) => draw(d.lan);
  return h("div", { class: "page" },
    head("Share on your network", "Phones, tablets and other computers can watch the overview. They can't start, stop or change anything."),
    area, error,
    h("p", { class: "muted lede" }, "Shared pages show this computer's load, its machines, and how runs ended. Commands, output, folders and rules stay here. "
      + "The connection isn't encrypted, so share only on a network you trust. Closing Sandcastle ends sharing and unpairs every device."));
}

/* ---- shell ---------------------------------------------------------------- */
const PAGES = { overview: ["Overview", overview], run: ["Run", runPage], vm: ["Virtual machine", vmPage], blocked: ["Blocked attempts", blockedPage],
  packages: ["Packages", packagesPage], rules: ["Rules", rulesPage], health: ["Sandbox checks", healthPage], share: ["Sharing", sharePage] };
const main = h("main"), lost = h("div", { class: "lost", role: "alert", hidden: true }, "Lost contact with Sandcastle. Trying again…");
const nav = h("nav", { class: "nav", "aria-label": "Pages" });
let visit = 0;

async function go(name) {
  const mine = ++visit;
  current = name; onLive = null; vmDetach();
  nav.querySelectorAll("button").forEach((b) => {
    if (b.dataset.page === name) { b.setAttribute("aria-current", "page"); b.scrollIntoView({ block: "nearest", inline: "nearest" }); }
    else b.removeAttribute("aria-current");
  });
  let page;
  try { page = await PAGES[name][1](); }
  catch (e) { page = h("div", { class: "page" }, head(PAGES[name][0]), note("no", e.message || "This page didn't load.")); }
  if (mine !== visit) return;
  const show = () => { main.replaceChildren(lost, page); if (onLive && live) onLive(live); };
  if (document.startViewTransition && !document.hidden && main.childElementCount) document.startViewTransition(show);
  else show();
}

function badge() {
  const b = nav.querySelector('[data-page="blocked"]');
  if (!b) return;
  const n = b.querySelector(".count");
  if (n) n.remove();
  if (live.blocked) b.append(h("span", { class: "count" }, String(live.blocked)));
}
async function poll() {
  try {
    const d = await api("/api/live");
    if (d.httpStatus === 401) { pairPage("This device was unpaired. Enter the new code."); return; }
    if (d.httpStatus !== 200) throw new Error("bad status");
    live = d; lost.hidden = true; badge();
    if (onLive) onLive(d);
  } catch (e) { lost.hidden = false; }
  setTimeout(poll, document.hidden ? 10000 : 2000);
}
async function start(role) {
  if (role === "owner") {
    Object.entries(PAGES).forEach(([key, [label]]) => nav.append(h("button", { "data-page": key, onclick: () => go(key) }, label)));
    const version = h("p", { class: "version" });
    app.replaceChildren(h("div", { class: "shell" }, h("div", { class: "rail" },
      h("div", { class: "brand" }, h("img", { src: "/icon.svg", alt: "" }), "Sandcastle"), nav, version, swell("", 150, 14), swell("", 96, 10)), main));
    api("/api/live").then((d) => { version.textContent = "Version " + d.version; }).catch(() => {});
  } else app.replaceChildren(h("div", { class: "shell viewer" }, main));
  await go("overview");
  poll();
}

/* ---- pairing (other devices) ---------------------------------------------- */
function pairPage(message) {
  onLive = null;
  const input = h("input", { "aria-label": "Pairing code", autocomplete: "off", autocapitalize: "characters", spellcheck: "false", maxlength: "9", placeholder: "XXXX-XXXX" });
  const result = h("div");
  const button = h("button", { class: "btn main", type: "submit" }, "Pair this device");
  async function pair() {
    button.disabled = true;
    try {
      const r = await api("/api/pair", { code: input.value });
      if (r.ok) { start("viewer"); return; }
      result.replaceChildren(note("no", r.reason === "wait" ? "Too many wrong codes. Wait a minute, then try again."
        : "That code doesn't match. Check the Sharing page on the computer."));
    } catch (e) { result.replaceChildren(note("no", "Can't reach the computer. Check that Sandcastle is still sharing.")); }
    button.disabled = false;
  }
  app.replaceChildren(h("div", { class: "pair" }, h("img", { src: "/icon.svg", alt: "" }), h("h1", {}, "Pair with Sandcastle"),
    h("p", { class: "muted" }, message || "Enter the code from the Sharing page on the computer running Sandcastle."),
    h("form", { onsubmit: (e) => { e.preventDefault(); pair(); } }, input, button), result));
  const code = new URLSearchParams(location.hash.slice(1)).get("code");
  if (code) {
    history.replaceState(null, "", location.pathname);   // don't leave the code in history
    input.value = code; pair();
  } else input.focus();
}

/* The owner's window rests in the background; a wall tablet keeps moving. */
if (token) {
  const rest = () => document.body.classList.toggle("resting", !document.hasFocus());
  addEventListener("focus", rest); addEventListener("blur", rest);
}

(async function boot() {
  setTime();
  try {
    const me = await api("/api/session");
    if (me.role === "owner" || me.paired) start(me.role);
    else if (me.role === "viewer") pairPage();
    else throw new Error("no session");
  } catch (e) {
    app.replaceChildren(h("div", { class: "pair" }, h("h1", {}, "Can't open the dashboard"),
      h("p", {}, "Open it with the full link Sandcastle printed when it started.")));
  }
})();
