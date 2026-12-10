/* SandCastle Console — vanilla JS, zero dependencies.
   Talks to the console API with the per-launch session token. */
"use strict";

/* ---- session token ---------------------------------------------------- */
const token = new URLSearchParams(location.search).get("token")
  || sessionStorage.getItem("sc-token") || "";
sessionStorage.setItem("sc-token", token);

async function api(path, method, body) {
  const opts = {
    method: method || "GET",
    headers: { "X-Sandcastle-Token": token },
  };
  if (body !== undefined) {
    opts.headers["Content-Type"] = "application/json";
    opts.body = JSON.stringify(body);
  }
  const res = await fetch(path, opts);
  let data = null;
  try { data = await res.json(); } catch (e) { /* non-JSON error page */ }
  if (!res.ok && data === null) {
    throw new Error("HTTP " + res.status);
  }
  return { status: res.status, data: data || {} };
}

/* ---- helpers ----------------------------------------------------------- */
function esc(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({
    "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;",
  }[c]));
}

/* minimal shlex: split a command line into argv (quotes honored) */
function splitArgs(line) {
  const out = [];
  let cur = "", quote = null, has = false;
  for (let i = 0; i < line.length; i++) {
    const c = line[i];
    if (quote) {
      if (c === quote) quote = null;
      else cur += c;
    } else if (c === '"' || c === "'") {
      quote = c; has = true;
    } else if (/\s/.test(c)) {
      if (cur || has) { out.push(cur); cur = ""; has = false; }
    } else cur += c;
  }
  if (cur || has) out.push(cur);
  return out;
}

function flash(el, cls, html) {
  el.className = "panel-" + cls;
  el.innerHTML = html;
}

/* ---- view switching ------------------------------------------------------ */
const views = {};
document.querySelectorAll("#nav button").forEach((btn) => {
  views[btn.dataset.view] = document.getElementById(btn.dataset.view);
  btn.addEventListener("click", () => {
    document.querySelectorAll("#nav button").forEach((b) => b.classList.remove("active"));
    btn.classList.add("active");
    Object.values(views).forEach((v) => v.classList.add("hidden"));
    views[btn.dataset.view].classList.remove("hidden");
    const loaders = {
      overview: loadOverview, spec: loadSpec,
      reports: loadReports, run: null, fetch: null, vm: loadVm,
    };
    if (btn.dataset.view !== "vm") vmStopLive();
    if (loaders[btn.dataset.view]) loaders[btn.dataset.view]();
  });
});

/* ---- overview ------------------------------------------------------------ */
function vendorProfile(spec, vendor) {
  const v = spec && spec.gpu && spec.gpu[vendor];
  if (v === true) return "compute";
  if (v && typeof v === "object") return v.profile || "compute";
  return null;
}

async function loadOverview() {
  const view = views.overview;
  view.innerHTML = '<p class="hint">Loading host status…</p>';
  let r;
  try { r = await api("/api/overview"); }
  catch (e) { view.innerHTML = '<p class="panel-error">Console unreachable: ' + esc(e.message) + "</p>"; return; }
  const d = r.data;
  const probesState = d.probes || { status: "running", probes: [] };
  const probes = probesState.probes || [];
  const passes = probes.filter((p) => p.status === "PASS").length;
  const degraded = probes.filter((p) => p.status === "DEGRADED").length;
  const warns = probes.filter((p) => p.status === "WARN").length;
  const strict = d.network && d.network.strict;
  const gpuOn = ["amd", "nvidia"].filter((v) => vendorProfile(d.spec, v))
    .map((v) => v.toUpperCase() + " · " + vendorProfile(d.spec, v));
  const vm = d.vm || { enabled: false, running: false };
  const vmNote = !vm.enabled ? "opt-in 'vm' spec section (ADR-013)"
    : (vm.running
      ? "pid " + vm.pid + " · kvm " + (vm.kvm ? "on" : "off") + " · ADR-013"
      : "enabled, not running");

  let probeRows = "";
  if (probesState.status === "running") {
    probeRows = '<p class="small">Probing host capabilities…</p>';
  } else {
    probeRows = '<div class="table-wrap"><table><thead><tr><th>Probe</th><th>Result</th></tr></thead><tbody>' +
      probes.map((p) => {
        const cls = p.status === "PASS" ? "pass"
          : (p.status === "FAIL" ? "blocked" : "degraded");
        return "<tr><td><div class='mono'>" + esc(p.name) + "</div>" +
        "<div class='small'>" + esc(p.detail) + "</div></td>" +
        "<td><span class='badge " + cls +
        "'>" + esc(p.status) + "</span></td></tr>";
      }).join("") +
      "</tbody></table></div>";
  }

  const runs = d.runs || [];
  const advisory = [degraded ? degraded + " degraded-OK" : null,
                     warns ? warns + " warning(s)" : null]
    .filter(Boolean).join(" · ") || "all green";
  view.innerHTML =
    "<h1>Host status</h1>" +
    '<p class="hint">Live lockdown health, probe results and what the sandboxes have been stopping.</p>' +
    '<div class="cards">' +
      '<div class="card"><h2>Lockdown</h2><div class="big emerald">Active</div>' +
        '<div class="note">network: ' + esc(d.network ? d.network.mode : "off") +
        (strict ? " · strict (exit 78 on any attempt)" : " · strict off") + "</div></div>" +
      '<div class="card"><h2>Host probes</h2><div class="big">' +
        (probesState.status === "running" ? "…" : passes + "/" + probes.length + " pass") +
        '</div><div class="note">' + advisory + "</div></div>" +
      '<div class="card"><h2>GPU</h2><div class="big">' +
        (gpuOn.length ? '<span class="emerald">' + esc(gpuOn.join(" + ")) + '</span>' : "off") +
        '</div><div class="note">' + (gpuOn.length
          ? "opt-in per spec; network lockdown intact (ADR-010/012)"
          : "opt-in per spec (AMD/NVIDIA compute/graphics)") + "</div></div>" +
      '<div class="card"><h2>Session runs</h2><div class="big">' + runs.length + "</div>" +
        '<div class="note">this console session</div></div>' +
      '<div class="card"><h2>Virtual machine</h2><div class="big ' +
        (vm.running ? "emerald" : "") + '">' +
        (!vm.enabled ? "off" : (vm.running ? "running" : "stopped")) + "</div>" +
        '<div class="note">' + esc(vmNote) + "</div></div>" +
    "</div>" +
    '<div class="grid2" style="margin-top:12px">' +
      '<div class="card"><h2>Probes (' + probes.length + ")</h2>" + probeRows + "</div>" +
      '<div><div class="card"><h2>Quick actions</h2>' +
        '<button class="action" data-goto="run">Run something in a sandbox <span>&rarr;</span></button>' +
        '<button class="action" data-goto="vm">Open the virtual machine <span>&rarr;</span></button>' +
        '<button class="action" data-goto="fetch">Fetch a dependency through the gate <span>&rarr;</span></button>' +
        '<button class="action" data-goto="spec">Edit the sandbox spec <span>&rarr;</span></button>' +
        '<button class="action" id="reprobes">Re-run probes <span>&#8635;</span></button>' +
      "</div>" +
      '<div class="card" style="margin-top:12px"><h2>Recent runs</h2>' +
        (runs.length
          ? '<ul class="oklist">' + runs.map((run) =>
              "<li><span class='mono'>" + esc(run.cmd.join(" ")) + "</span>" +
              "<span class='mono'>" + (run.status === "running" ? "running…" :
                "<span class='" + (run.returncode === 0 ? "emerald" : "amber") + "'>exit " +
                run.returncode + "</span>") + "</span></li>").join("") + "</ul>"
          : '<p class="small">No runs yet this session.</p>') +
      "</div></div>" +
    "</div>";

  view.querySelectorAll("[data-goto]").forEach((b) => b.addEventListener("click",
    () => document.querySelector('#nav button[data-view="' + b.dataset.goto + '"]').click()));
  const reprobes = view.querySelector("#reprobes");
  if (reprobes) reprobes.addEventListener("click", async () => {
    await api("/api/probes", "POST", {});
    setTimeout(loadOverview, 400);
  });
}

/* ---- spec ------------------------------------------------------------------ */
async function loadSpec() {
  const view = views.spec;
  view.innerHTML = '<p class="hint">Loading spec…</p>';
  const r = await api("/api/spec");
  const spec = r.data.spec || {};
  const net = spec.network || {};
  const limits = spec.limits || {};
  const mounts = ((spec.filesystem || {}).mounts || [])
    .map((m) => m.host + " -> " + m.to + (m.mode === "rw" ? " rw" : "")).join("\n");

  view.innerHTML =
    "<h1>Sandbox spec</h1>" +
    '<p class="hint">The sandcastle.json contract, as a form. Save validates before writing; bad specs are rejected.</p>' +
    '<div class="grid2">' +
      '<div class="card">' +
        '<div class="field"><label for="f-workdir">Workdir (mounted rw at /work)</label>' +
        '<input id="f-workdir" class="mono" value="' + esc(spec.workdir || ".") + '"></div>' +
        '<div class="field"><label for="f-mode">Network mode</label><select id="f-mode">' +
          '<option value="off"' + (net.mode !== "loopback" ? " selected" : "") + '>off — fully air-gapped (default)</option>' +
          '<option value="loopback"' + (net.mode === "loopback" ? " selected" : "") + '>loopback — 127.x only</option>' +
        '</select><div class="small" id="mode-note"></div></div>' +
        '<div class="field"><label><input type="checkbox" id="f-strict" style="margin-right:6px"' +
        (net.strict ? " checked" : "") + '>Strict mode — any blocked attempt fails the run (exit 78)</label></div>' +
        ["amd", "nvidia"].map((v) => {
          const p = vendorProfile(spec, v) || "compute";
          const computeDesc = v === "amd"
            ? "compute — ROCm/HIP/OpenCL (/dev/kfd + render nodes)"
            : "compute — CUDA/OpenCL (/dev/nvidiactl + nvidia[0-9]* + nvidia-uvm)";
          const fullDesc = v === "amd" ? "/dev/dri/card*" : "/dev/nvidia-modeset";
          return '<div class="field"><label><input type="checkbox" id="f-gpu-' + v + '" style="margin-right:6px"' +
          (vendorProfile(spec, v) ? " checked" : "") + '>' +
          (v === "amd" ? "AMD GPU passthrough — opt-in (ADR-010)" : "NVIDIA GPU passthrough — opt-in (ADR-012)") +
          '</label><select id="f-gpu-' + v + '-profile" style="margin-top:6px">' +
            '<option value="compute"' + (p !== "full" ? " selected" : "") + '>' + computeDesc + '</option>' +
            '<option value="full"' + (p === "full" ? " selected" : "") +
            '>full — adds graphics (' + fullDesc + ')</option>' +
          '</select></div>';
        }).join("") +
        '<div class="small">Default off. GPU runs keep the network lockdown; the memory boundary is relaxed (GPU DMA). The probes command warns when a vendor has no GPU present.</div>' +
        '<div class="field"><label><input type="checkbox" id="f-attr-native" style="margin-right:6px"' +
        (spec && spec.attribution && spec.attribution.native ? " checked" : "") + '>Native-code attribution — opt-in (ADR-011)</label>' +
        '<div class="small">Default off. Blocked socket() calls are attributed to the exact native executable (seccomp user-notify, deny-only) before being denied with EPERM. Requires kernel &ge; 5.0; the user-notif probe checks this host.</div></div>' +
        (spec.vm
          ? '<div class="field"><label>Virtual machine (vm section, ADR-013)</label>' +
            '<div class="small">Present and preserved as-is when saving from this editor — edit it in sandcastle.json. ' +
            'Manage it live on the <a href="#" id="goto-vm">VM</a> view.</div></div>'
          : '<div class="small">No vm section. Add one to sandcastle.json to enable the opt-in VM boundary (ADR-013).</div>') +
        '<div class="field"><label>Limits</label><div class="row">' +
          [["processes", "processes"], ["open_files", "open files"], ["file_size_mb", "file MB"],
           ["cpu_seconds", "CPU s"], ["core_mb", "core MB"]].map(([k, label]) =>
            '<span style="flex:1;min-width:90px"><label class="small" for="lim-' + k + '">' + label + "</label>" +
            '<input id="lim-' + k + '" type="number" value="' + esc(limits[k] !== undefined ? limits[k] : "") + '"></span>').join("") +
        "</div></div>" +
        '<div class="field"><label for="f-mounts">Extra mounts (host -&gt; target, one per line; rw for writable)</label>' +
        '<textarea id="f-mounts" rows="3" placeholder="./data -> /data">' + esc(mounts) + "</textarea>" +
        '<div class="small">Validated: ".." traversal and reserved targets (/old, /proc, /dev, /tmp, /work, …) are rejected.</div></div>' +
        '<div class="row"><button class="primary" id="save-spec">Save spec</button><span id="spec-status" class="small"></span></div>' +
        '<div id="spec-result"></div>' +
      "</div>" +
      '<div class="card"><h2>sandcastle.json (live preview)</h2><pre class="json" id="spec-preview"></pre></div>' +
    "</div>";

  const fields = {
    workdir: view.querySelector("#f-workdir"), mode: view.querySelector("#f-mode"),
    strict: view.querySelector("#f-strict"), mounts: view.querySelector("#f-mounts"),
    gpuAmd: view.querySelector("#f-gpu-amd"), gpuAmdProfile: view.querySelector("#f-gpu-amd-profile"),
    gpuNvidia: view.querySelector("#f-gpu-nvidia"), gpuNvidiaProfile: view.querySelector("#f-gpu-nvidia-profile"),
    attrNative: view.querySelector("#f-attr-native"),
    limits: {}, result: view.querySelector("#spec-result"),
    preview: view.querySelector("#spec-preview"), note: view.querySelector("#mode-note"),
  };
  ["processes", "open_files", "file_size_mb", "cpu_seconds", "core_mb"].forEach((k) => {
    fields.limits[k] = view.querySelector("#lim-" + k);
  });

  function buildSpec() {
    const lim = {};
    Object.keys(fields.limits).forEach((k) => {
      const v = parseInt(fields.limits[k].value, 10);
      if (!Number.isNaN(v)) lim[k] = v;
    });
    const mounts = fields.mounts.value.split("\n").map((l) => l.trim())
      .filter(Boolean).map((l) => {
        const m = l.match(/^(.*?)\s*->\s*(\S+)(\s+rw)?$/);
        if (!m) return null;
        return { host: m[1], to: m[2], mode: m[3] ? "rw" : "ro" };
      }).filter(Boolean);
    const next = {
      version: 1, workdir: fields.workdir.value || ".",
      network: { mode: fields.mode.value, strict: fields.strict.checked },
      filesystem: { mounts: mounts }, limits: lim,
      env: (spec.env || { pass: [], set: {} }), offline: (spec.offline || { pip: true, npm: false }),
    };
    const gpu = {};
    if (fields.gpuAmd.checked) {
      gpu.amd = { profile: fields.gpuAmdProfile.value };
    }
    if (fields.gpuNvidia.checked) {
      gpu.nvidia = { profile: fields.gpuNvidiaProfile.value };
    }
    if (Object.keys(gpu).length) {
      next.gpu = gpu;
    }
    if (fields.attrNative.checked) {
      next.attribution = { native: true };
    }
    // the vm section (ADR-013) has no form fields here; preserve it as-is
    // so saving from this editor never silently drops it
    if (spec.vm) next.vm = spec.vm;
    return next;
  }

  function refresh() {
    fields.preview.textContent = JSON.stringify(buildSpec(), null, 2);
    fields.note.textContent = fields.mode.value === "off"
      ? "No AF_INET sockets can be created at all; seccomp enforces it at the kernel."
      : "AF_INET allowed inside the namespace, but only 127.x / ::1 / localhost; anything else is blocked and reported.";
  }
  Object.values(fields).concat(Object.values(fields.limits)).forEach((f) => {
    if (f && f.addEventListener) f.addEventListener("input", refresh);
    if (f && f.addEventListener) f.addEventListener("change", refresh);
  });
  refresh();

  view.querySelector("#save-spec").addEventListener("click", async () => {
    fields.result.textContent = "";
    const r = await api("/api/spec", "POST", { spec: buildSpec() });
    if (r.data.ok) {
      flash(fields.result, "ok", "Saved and validated.");
    } else {
      flash(fields.result, "error", "<strong>Rejected:</strong> " + esc(r.data.error || "invalid spec"));
    }
  });
  const gotoVm = view.querySelector("#goto-vm");
  if (gotoVm) gotoVm.addEventListener("click", (e) => {
    e.preventDefault();
    document.querySelector('#nav button[data-view="vm"]').click();
  });
}

/* ---- run --------------------------------------------------------------------- */
const PRESETS = [
  ["echo hello world", "clean run — the sandbox stays air-gapped"],
  ["python3 --version", "quick environment check"],
  ["python3 -c \"import socket; socket.create_connection(('93.184.216.34', 80), timeout=2)\"",
   "a script that tries to reach the internet"],
  ["pip install requests", "third-party code reaching for PyPI — caught and attributed"],
];

let pollTimer = null;

function initRun() {
  const view = views.run;
  view.innerHTML =
    "<h1>Run console</h1>" +
    '<p class="hint">Launch a command inside the locked-down sandbox; the same CLI path as <code>sandcastle run</code>.</p>' +
    '<div class="card">' +
      '<div class="row"><input id="run-cmd" class="mono" style="flex:1;min-width:0" ' +
      'placeholder="your command" value="echo hello world" aria-label="Command to run">' +
      '<button class="primary" id="run-start">Run in sandbox</button></div>' +
      '<div class="chips" id="run-presets">' +
      PRESETS.map(([label], i) =>
        '<button class="chip' + (i === 0 ? " active" : "") + '" data-cmd="' + esc(label) + '">' + esc(label) + "</button>").join("") +
      "</div></div>" +
    '<div class="card" style="margin-top:12px"><h2>Sandbox output</h2>' +
      '<pre class="console" id="run-out">Sandbox idle. Pick a preset and press Run.</pre>' +
      '<div class="row" id="run-result" style="margin-top:10px"></div></div>';

  const cmdEl = view.querySelector("#run-cmd");
  const out = view.querySelector("#run-out");
  const result = view.querySelector("#run-result");

  view.querySelectorAll(".chip").forEach((chip) => chip.addEventListener("click", () => {
    view.querySelectorAll(".chip").forEach((c) => c.classList.remove("active"));
    chip.classList.add("active");
    cmdEl.value = chip.dataset.cmd;
  }));
  cmdEl.addEventListener("input", () =>
    view.querySelectorAll(".chip").forEach((c) => c.classList.remove("active")));
  // Enter runs the command (mobile keyboards send "Go"/"Unidentified" too —
  // the Send/Run button is the fallback, this just makes Enter work)
  cmdEl.addEventListener("keydown", (ev) => {
    if (ev.key === "Enter") {
      ev.preventDefault();
      view.querySelector("#run-start").click();
    }
  });

  view.querySelector("#run-start").addEventListener("click", async () => {
    const cmd = splitArgs(cmdEl.value);
    if (!cmd.length) { out.textContent = "Empty command."; return; }
    clearInterval(pollTimer);
    out.textContent = "mounting locked-down sandbox…\n";
    result.innerHTML = "";
    const start = await api("/api/run", "POST", { cmd: cmd });
    if (!start.data.ok) {
      out.textContent = "";
      flash(result, "error", "<strong>Rejected:</strong> " + esc(start.data.error || "could not start run"));
      return;
    }
    const id = start.data.run_id;
    pollTimer = setInterval(async () => {
      const r = await api("/api/runs/" + id);
      out.innerHTML = esc(r.data.output || "");
      out.scrollTop = out.scrollHeight;  // keep the newest output in view
      if (r.data.status === "done") {
        clearInterval(pollTimer);
        const code = r.data.returncode;
        result.innerHTML = "Run finished with " +
          '<span class="exit' + (code === 0 ? "" : " warn") + '">exit ' + code + "</span>" +
          (code === 78 ? '<span class="small amber">strict mode: the network attempt failed the run</span>' : "");
      }
    }, 700);
  });
}

/* ---- reports -------------------------------------------------------------------- */
async function loadReports() {
  const view = views.reports;
  view.innerHTML = '<p class="hint">Loading report…</p>';
  const r = await api("/api/report");
  const s = r.data.summary || { count: 0, by_kind: {}, by_origin: {}, targets: [] };
  const advice = r.data.advice || [];

  if (!s.count) {
    view.innerHTML = "<h1>Network attempt report</h1>" +
      '<p class="hint">Every blocked attempt, where it came from, and what to do about it.</p>' +
      '<div class="card" style="text-align:center;padding:40px">' +
      '<div class="big emerald">&#10003;</div>' +
      "<p>SandCastle report: no network attempts. The sandbox stayed air-gapped.</p>" +
      '<button class="ghost" id="go-run" style="margin-top:6px">Run a demo command to see reports</button></div>';
    view.querySelector("#go-run").addEventListener("click",
      () => document.querySelector('#nav button[data-view="run"]').click());
    return;
  }

  const kinds = Object.entries(s.by_kind).map(([k, n]) =>
    '<span class="badge blocked">' + esc(k) + ": " + n + "</span>").join(" ");
  const origins = Object.entries(s.by_origin).map(([o, n]) =>
    "<tr><td class='mono'>" + esc(o) + "</td><td>" + n + "</td></tr>").join("");

  view.innerHTML = "<h1>Network attempt report</h1>" +
    '<p class="hint">Every blocked attempt, where it came from, and what to do about it.</p>' +
    '<div class="grid2">' +
      '<div class="card"><h2>' + s.count + " attempt" + (s.count === 1 ? "" : "s") + " blocked and reported</h2>" +
      '<div class="row">' + kinds + "</div>" +
      '<div class="small" style="margin-top:8px">targets: ' +
      esc((s.targets || []).slice(0, 10).join(", ") || "—") + "</div>" +
      '<div class="table-wrap"><table style="margin-top:12px"><thead><tr><th>Origin</th><th>Attempts</th></tr></thead><tbody>' +
      origins + "</tbody></table></div></div>" +
      '<div class="card"><h2>Scrutiny alternatives to evaluate</h2><div class="scratch"><ol>' +
      advice.map((a) => "<li>" + esc(a) + "</li>").join("") +
      "</ol></div><p class='small'>The full record lives in the workdir as network-attempts.jsonl — machine-readable for the League.</p></div>" +
    "</div>";
}

/* ---- fetch gate --------------------------------------------------------------------- */
function initFetch() {
  const view = views.fetch;
  view.innerHTML =
    "<h1>Pre-Build Dependency Gate</h1>" +
    '<p class="hint">Third-party downloads happen host-side, before the build, with your approval recorded — never from inside a sandbox.</p>' +
    '<div class="grid2">' +
      '<div class="card">' +
        '<div class="field"><label for="fx-tool">Tool</label><select id="fx-tool">' +
          '<option value="pip">pip</option><option value="npm">npm</option></select></div>' +
        '<div class="field"><label for="fx-pkgs">Packages</label>' +
        '<input id="fx-pkgs" class="mono" value="requests" placeholder="requests numpy"></div>' +
        '<div class="field"><label for="fx-approver">Owner approval (required)</label>' +
        '<input id="fx-approver" placeholder="--approved-by \u0027<your name>\u0027">' +
        '<div class="small">Recorded in the scrutiny manifest; URL (security auditor) reviews it before build use.</div></div>' +
        '<button class="primary" id="fx-go" style="width:100%">Fetch into offline cache</button>' +
        '<div id="fx-result"></div>' +
      "</div>" +
      '<div class="card"><h2>Cache status</h2><div id="fx-cache"><p class="small">Nothing fetched this session yet.</p></div>' +
      '<button class="ghost" id="fx-verify" style="margin-top:10px">Verify cache (hash check)</button>' +
      '<div id="fx-verify-result"></div></div>' +
    "</div>";

  const result = view.querySelector("#fx-result");
  const cacheEl = view.querySelector("#fx-cache");
  const verifyResult = view.querySelector("#fx-verify-result");

  view.querySelector("#fx-go").addEventListener("click", async () => {
    const pkgs = view.querySelector("#fx-pkgs").value.split(/\s+/).filter(Boolean);
    const r = await api("/api/fetch", "POST", {
      tool: view.querySelector("#fx-tool").value,
      packages: pkgs,
      approved_by: view.querySelector("#fx-approver").value,
    });
    if (r.data.ok) {
      const m = r.data.manifest || { entries: [] };
      flash(result, "ok", "Fetched " + (m.entries || []).length +
        " artifact(s) into the offline cache. URL review: pending.");
      cacheEl.innerHTML = "<ul class='oklist'>" + (m.entries || []).map((e) =>
        "<li><span class='mono'>" + esc(e.file) + "</span>" +
        "<span class='mono'>sha256:" + esc((e.sha256 || "").slice(0, 12)) + "…</span></li>").join("") + "</ul>";
    } else if (r.data.gate) {
      flash(result, "error", "<span class='mono'>exit 77</span> — <strong>gate not satisfied.</strong><br>" +
        esc(r.data.error || ""));
    } else {
      flash(result, "error", esc(r.data.error || "fetch failed"));
    }
  });

  view.querySelector("#fx-verify").addEventListener("click", async () => {
    const r = await api("/api/verify-cache", "POST", {});
    if (r.data.ok) {
      flash(verifyResult, "ok", "Cache intact: hashes match the fetch manifest.");
    } else {
      flash(verifyResult, "error", "<strong>Problems:</strong><br>" +
        (r.data.problems || []).map((p) => esc(p)).join("<br>"));
    }
  });
}

/* ---- vm view (ADR-013) ------------------------------------------------------------ */
let vmPollTimer = null;
let vmStream = null;

function vmStopLive() {
  if (vmPollTimer) { clearInterval(vmPollTimer); vmPollTimer = null; }
  if (vmStream) { vmStream.close(); vmStream = null; }
}

function initVm() {
  const view = views.vm;
  view.innerHTML =
    "<h1>Virtual machine</h1>" +
    '<p class="hint">The opt-in VM boundary (ADR-013): a hypervisor-backed guest on this host, ' +
    "logged into via the serial console below or via ssh. Same code path as <code>sandcastle vm</code>.</p>" +
    '<div class="grid2">' +
      '<div class="card"><h2>Status</h2>' +
        '<div class="row"><span class="badge" id="vm-badge">…</span>' +
        '<button class="primary" id="vm-start">Start VM</button>' +
        '<button class="ghost" id="vm-stop">Stop VM</button></div>' +
        '<div class="small" id="vm-detail" style="margin-top:8px">loading…</div>' +
        '<div class="small" id="vm-ssh" style="margin-top:6px"></div>' +
        '<div id="vm-action-result"></div>' +
      "</div>" +
      '<div class="card"><h2>Console</h2>' +
        '<pre class="console" id="vm-out">Attach to see the guest serial console (its login prompt).</pre>' +
        // form submit: works with Enter on every mobile keyboard (incl. IME "Go")
        '<form id="vm-form" style="display:flex;gap:8px;margin-top:8px">' +
          '<input id="vm-in" class="mono" style="flex:1;min-width:0" placeholder="type here, Enter sends" aria-label="Console input" autocomplete="off">' +
          '<button class="ghost" id="vm-send" type="submit">Send</button>' +
        "</form>" +
        '<div class="row" style="margin-top:8px">' +
          '<button class="ghost" id="vm-ctrlc" title="send SIGINT (0x03)">Ctrl-C</button>' +
          '<button class="ghost" id="vm-attach">Attach</button>' +
          '<button class="ghost" id="vm-detach">Detach</button>' +
        "</div>" +
        '<div class="small">Attach opens a live stream of the serial console; Detach closes it. ' +
        "For ssh instead: <span class='mono' id='vm-ssh-cmd'></span></div>" +
      "</div>" +
    "</div>";

  const out = view.querySelector("#vm-out");
  const inEl = view.querySelector("#vm-in");
  const badge = view.querySelector("#vm-badge");
  const detail = view.querySelector("#vm-detail");
  const sshLine = view.querySelector("#vm-ssh");
  const sshCmd = view.querySelector("#vm-ssh-cmd");
  const result = view.querySelector("#vm-action-result");
  const startBtn = view.querySelector("#vm-start");
  const stopBtn = view.querySelector("#vm-stop");

  async function sendInput(text) {
    const r = await api("/api/vm/console/input", "POST", { text: text });
    if (!r.data.ok) flash(result, "error", esc(r.data.error || "input failed"));
  }

  view.querySelector("#vm-form").addEventListener("submit", (ev) => {
    ev.preventDefault();
    if (inEl.value) { sendInput(inEl.value + "\n"); inEl.value = ""; }
  });
  // the virtual keyboard covers the output; bring the input into view on focus
  inEl.addEventListener("focus", () => {
    setTimeout(() => inEl.scrollIntoView({ block: "end" }), 250);
  });
  view.querySelector("#vm-ctrlc").addEventListener("click", () => sendInput("\x03"));

  const dec = new TextDecoder("utf-8");  // multibyte-safe across SSE chunks
  let pending = "";
  view.querySelector("#vm-attach").addEventListener("click", () => {
    if (vmStream) return;
    out.textContent = "";
    vmStream = new EventSource("/api/vm/console/stream?token=" + encodeURIComponent(token));
    // the server resends the whole buffer from offset 0 on every (re)connect —
    // clearing on open makes a mobile reconnect resync instead of duplicating
    vmStream.onopen = () => { out.textContent = ""; };
    vmStream.onmessage = (e) => {
      const bytes = Uint8Array.from(atob(e.data), (c) => c.charCodeAt(0));
      pending += dec.decode(bytes, { stream: true });
      requestAnimationFrame(() => {
        out.textContent += pending;
        pending = "";
        // autoscroll only while the user is near the bottom (don't fight scroll-up)
        if (out.scrollTop + out.clientHeight >= out.scrollHeight - 48) {
          out.scrollTop = out.scrollHeight;
        }
      });
    };
    vmStream.addEventListener("closed", () => {
      out.textContent += "\n[console closed — the VM stopped or the session was detached]\n";
    });
    vmStream.onerror = () => { /* EventSource auto-reconnects; onopen resyncs */ };
  });
  view.querySelector("#vm-detach").addEventListener("click", async () => {
    if (vmStream) { vmStream.close(); vmStream = null; }
    await api("/api/vm/console/detach", "POST", {});
    out.textContent += "\n[detached]\n";
  });

  startBtn.addEventListener("click", async () => {
    startBtn.disabled = true;
    flash(result, "warn", "Starting the VM (hypervisor boot can take a moment)…");
    const r = await api("/api/vm/start", "POST", {});
    if (r.data.ok) {
      flash(result, "ok", "VM started.");
    } else {
      flash(result, "error", "<strong>Start failed:</strong> " + esc(r.data.error || "unknown error"));
    }
    startBtn.disabled = false;
    updateVmStatus();
  });
  stopBtn.addEventListener("click", async () => {
    stopBtn.disabled = true;
    const r = await api("/api/vm/stop", "POST", {});
    if (r.data.ok) {
      flash(result, r.data.refused ? "error" : "ok", esc(r.data.note || "stopped"));
    } else {
      flash(result, "error", "<strong>Stop failed:</strong> " + esc(r.data.error || "unknown error"));
    }
    stopBtn.disabled = false;
    if (vmStream) { vmStream.close(); vmStream = null; }
    updateVmStatus();
  });

  view._updateVmStatus = updateVmStatus;
  updateVmStatus();
}

async function updateVmStatus() {
  const view = views.vm;
  if (!view._updateVmStatus) return;
  let d;
  try {
    const r = await api("/api/vm");
    d = r.data;
  } catch (e) { return; }
  const badge = view.querySelector("#vm-badge");
  const detail = view.querySelector("#vm-detail");
  const sshLine = view.querySelector("#vm-ssh");
  const sshCmd = view.querySelector("#vm-ssh-cmd");
  const startBtn = view.querySelector("#vm-start");
  const stopBtn = view.querySelector("#vm-stop");
  if (!d.enabled) {
    badge.className = "badge";
    badge.textContent = "off";
    detail.textContent = d.note || "no vm section";
    sshLine.textContent = "";
    sshCmd.textContent = "";
    startBtn.disabled = true;
    stopBtn.disabled = true;
    return;
  }
  if (d.running) {
    badge.className = "badge pass";
    badge.textContent = "running";
    const cfg = d.config || {};
    detail.textContent = "pid " + d.pid + " · " + (d.binary || "") +
      " · kvm " + (d.kvm ? "on" : "off (TCG)") +
      " · " + (cfg.cpus || "?") + " cpu(s), " + (cfg.memory_mb || "?") + " MiB" +
      " · network " + (cfg.network || "none") +
      (d.uptime_s != null ? " · up " + Math.round(d.uptime_s) + "s" : "");
    startBtn.disabled = true;
    stopBtn.disabled = false;
  } else {
    badge.className = "badge amber";
    badge.textContent = "stopped";
    detail.textContent = "enabled, not running";
    startBtn.disabled = false;
    stopBtn.disabled = true;
  }
  if (d.ssh_command) {
    sshLine.innerHTML = "log in over ssh: <span class='mono'>" + esc(d.ssh_command) + "</span>";
    sshCmd.textContent = d.ssh_command;
  } else {
    sshLine.textContent = "no ssh forward (needs vm.network \"user\" + vm.ssh_port) — use the console";
    sshCmd.textContent = "";
  }
}

async function loadVm() {
  updateVmStatus();
  if (!vmPollTimer) {
    vmPollTimer = setInterval(() => {
      if (!views.vm.classList.contains("hidden")) updateVmStatus();
    }, 2500);
  }
}

/* ---- boot -------------------------------------------------------------------------- */
document.getElementById("version-badge").textContent = "v" + (token ? "" : "");
loadOverview().then(() => {
  fetch("/api/overview").then((r) => r.json()).then((d) => {
    document.getElementById("version-badge").textContent = "v" + (d.version || "0.1.0");
    document.getElementById("foot-version").textContent = "v" + (d.version || "0.1.0");
  }).catch(() => {});
});
initRun();
initFetch();
initVm();
