"use strict";
// All dynamic text goes through textContent, so data can never become markup.

const initialHash = location.hash.slice(1);
const token = new URLSearchParams(initialHash).get("token") ||
  sessionStorage.getItem("token") || "";
sessionStorage.setItem("token", token);
const initialPage = initialHash && !initialHash.includes("token=") ? initialHash : "overview";
history.replaceState(null, "", `#${initialPage}`);

const PAGES = {
  overview: ["Overview", "What needs attention right now", "#6366f1", "M3 12l9-8 9 8M5 10v10h14V10"],
  alerts: ["Alerts", "Detections with reasons and next steps", "#e11d48", "M12 3l9 16H3zM12 10v4M12 17v.5"],
  mitre: ["ATT&CK Map", "Coverage heatmap with technique names", "#f43f5e", "M3 3h7v7H3zM14 3h7v7h-7zM3 14h7v7H3zM14 14h7v7h-7z"],
  activity: ["Live activity", "Events as they arrive", "#0891b2", "M3 12h4l3-8 4 16 3-8h4"],
  scan: ["Scan", "Check an APK, file or log. Files are never run", "#059669", "M11 4a7 7 0 100 14 7 7 0 000-14zM16 16l5 5"],
  response: ["Response", "Nothing runs until you approve it", "#d97706", "M12 3l8 4v5c0 5-3 8-8 9-5-1-8-4-8-9V7zM8 12l3 3 5-6"],
  audit: ["Audit trail", "Signed record of every decision", "#7c3aed", "M6 3h9l4 4v14H6zM9 12h7M9 16h7"],
  health: ["Monitors", "Which data sources are really running", "#db2777", "M12 21s-8-5-8-11a4 4 0 018-2 4 4 0 018 2c0 6-8 11-8 11z"],
};
const PATHS = {
  incidents: ["Incidents", "Alerts that share an address, account or file", "#c026d3", "M6 6h.01M18 6h.01M12 18h.01M6 6h12L12 18z"],
  cve: ["Vulnerabilities", "Known flaws in your software", "#ea580c", "M12 3v3M12 18v3M4 12h3M17 12h3M12 8a4 4 0 100 8 4 4 0 000-8z"],
  intel: ["Threat intel", "Known bad addresses and files", "#2563eb", "M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18"],
  twin: ["Attack paths", "What could an intruder reach?", "#0d9488", "M5 5h6v6H5zM13 13h6v6h-6zM11 8h5v5"],
  assistant: ["Assistant", "Plain-language explanations", "#9333ea", "M4 5h16v11H9l-5 4zM8 10h8"],
  settings: ["Settings", "Accounts and optional services", "#64748b", "M4 7h10M18 7h2M4 17h4M12 17h8M16 5v4M10 15v4"],
};
const ORDER = ["overview", "alerts", "mitre", "incidents", "activity", "scan", "response", "cve", "intel", "twin",
  "assistant", "audit", "health", "settings"];
const FORM_PAGES = new Set(["scan", "cve", "intel", "twin", "assistant", "settings", "incidents"]);
let session = sessionStorage.getItem("session") || "";
let needsAuthPause = false;
const authHeaders = () => ({ Authorization: `Bearer ${token}`, "x-session": session });
const view = document.getElementById("view");
let page = (PAGES[initialPage] || PATHS[initialPage]) ? initialPage : "overview";
let renderId = 0;

function el(tag, props = {}, ...children) {
  const node = document.createElement(tag);
  Object.assign(node, props);
  node.append(...children.filter((c) => c !== null && c !== undefined));
  return node;
}

function icon(path, tint) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  const attrs = { viewBox: "0 0 24 24", class: "icon", fill: "none", stroke: "currentColor",
    "stroke-width": "2", "stroke-linecap": "round", "stroke-linejoin": "round", "aria-hidden": "true" };
  Object.entries(attrs).forEach(([k, v]) => svg.setAttribute(k, v));
  svg.style.setProperty("--tint", tint);
  const line = document.createElementNS(ns, "path");
  line.setAttribute("d", path);
  svg.append(line);
  return svg;
}

function toast(message) {
  const note = el("div", { className: "toast", textContent: message });
  const stack = document.getElementById("toasts");
  stack.append(note);
  while (stack.children.length > 3) stack.firstChild.remove();
  setTimeout(() => note.remove(), 6000);
}

async function api(path, options = {}) {
  const response = await fetch(path, { ...options,
    headers: { ...authHeaders(), ...(options.headers || {}) } });
  const body = await response.json().catch(() => ({}));
  if (response.status === 403 && body.detail === "Please sign in") showSignIn();
  if (!response.ok) {
    throw new Error(typeof body.detail === "string" ? body.detail : `Request failed (${response.status})`);
  }
  return body;
}

const post = (path, body) => api(path, { method: "POST",
  headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) });

function button(label, run, key, primary = false) {
  const node = el("button", { type: "button", textContent: label, className: primary ? "primary" : "",
    onclick: async () => {
      try { await run(); await render(); } catch (error) { toast(error.message); }
    } });
  node.dataset.key = `${label}:${key}`;  // lets focus survive a live refresh
  return node;
}

const card = (title, ...children) => el("section", { className: "card" }, el("h2", { textContent: title }), ...children);
const badge = (severity) => el("span", { className: `badge ${severity}`, textContent: severity });
const list = (items, empty) => items.length
  ? el("ul", { className: "list" }, ...items)
  : el("p", { className: "muted", textContent: empty });
const when = (ts) => new Date(ts * 1000).toLocaleString();

function alertItem(alert) {
  const actions = el("div", { className: "row" });
  if (alert.status === "open") {
    if (alert.action && alert.source !== "Self-test") {
      const ttl = alert.action.type === "block_ip" ? select([["0", "Permanent"], ["900", "15 min"], ["3600", "1 hour"], ["86400", "24 hours"]], "3600") : null;
      if (ttl) actions.append(ttl);
      actions.append(button(`Propose: ${alert.action.type.replace("_", " ")}`, async () => {
        const body = ttl ? { ...alert.action, ttl_seconds: Number(ttl.value) } : alert.action;
        await post("/api/actions", body);
        toast("Added to Response. Approve it there.");
      }, alert.id, true));
    }
    actions.append(
      button("Investigate (5-agent)", async () => {
        const dossier = await post(`/api/investigations/${alert.id}`);
        state.investigation = dossier;
        toast(`5-agent dossier ready (${dossier.confidence} confidence).`);
      }, alert.id),
      button("Resolve", () => post(`/api/alerts/${alert.id}/status`, { status: "resolved" }), alert.id),
      button("False alarm", () => post(`/api/alerts/${alert.id}/status`, { status: "false_positive" }), alert.id));
  }
  return el("li", { className: "item" },
    el("div", { className: "row" }, el("strong", { textContent: alert.title }), badge(alert.severity)),
    el("p", { textContent: alert.why }),
    el("p", { textContent: `Next step: ${alert.next_step}` }),
    el("p", { className: "muted", textContent:
      `${alert.source} · ${alert.technique} · seen ${alert.count}× · ${when(alert.last_seen)} · ${alert.status}` }),
    actions);
}

const VIEWS = {
  async overview() {
    const [data, alerts] = await Promise.all([api("/api/overview"), api("/api/alerts")]);
    const stat = (label, value, tone) => el("section", { className: "card" },
      el("p", { className: "muted", textContent: label }),
      el("p", { className: `stat ${tone}`, textContent: String(value) }));
    const running = data.collectors.filter((c) => c.state === "running").length;
    return [
      el("div", { className: "grid" },
        stat("Open alerts", data.open_alerts, ""),
        stat("Critical", data.by_severity.critical || 0, "critical"),
        stat("High", data.by_severity.high || 0, "high"),
        stat("Monitors running", `${running}/${data.collectors.length}`, running === data.collectors.length ? "ok" : "high")),
      card("Latest open alerts", list(alerts.filter((a) => a.status === "open").slice(0, 4).map(alertItem),
        "No open alerts. This does not prove the PC is clean; check Monitors.")),
      card("Attack techniques in open alerts (MITRE ATT&CK)", list(data.by_technique.map(([id, n]) =>
        el("li", { className: "item row" }, el("span", { textContent: id }), el("strong", { textContent: `${n}` }))),
        "None yet.")),
    ];
  },
  async alerts() {
    const inv = state.investigation ? card(`5-agent dossier: ${state.investigation.title}`,
      el("p", {}, badge(state.investigation.severity), ` Confidence: ${state.investigation.confidence}`),
      list(state.investigation.steps.map((s) => el("li", { className: "item" },
        el("strong", { textContent: `${s.step}. ${s.agent}` }),
        el("p", { textContent: s.summary }),
        el("ul", { className: "small muted" }, ...s.findings.map((f) => el("li", { textContent: f }))))), "No steps."),
      button("Close dossier", () => { state.investigation = null; }, "inv-close")) : null;
    return [inv, card("All alerts", list((await api("/api/alerts")).map(alertItem), "No alerts yet."))];
  },
  async mitre() {
    const data = await api("/api/mitre");
    return [
      card(`MITRE ATT&CK Coverage (${data.unique_techniques} active technique(s), ${data.total_hits} open hit(s))`,
        el("div", { className: "mitre-grid" }, ...data.tactics.map((tac) =>
          el("div", { className: "mitre-col" },
            el("h3", {}, el("span", { textContent: tac.name }), el("span", { className: "muted", textContent: `${tac.hits}` })),
            ...tac.techniques.map((t) => el("div", { className: `mitre-cell ${t.severity ? `hit-${t.severity}` : ""}`, title: t.desc },
              el("strong", { textContent: t.id }),
              el("div", { textContent: t.name }),
              t.count ? el("div", { className: t.severity, textContent: `${t.count} open` }) : null)))))),
    ];
  },
  async activity() {
    const events = await api("/api/events");
    return [card("Latest 100 events", list(events.map((e) => el("li", { className: "item" },
      el("p", { textContent: e.summary }),
      el("p", { className: "muted", textContent: `${e.source} · ${when(e.ts)}` }))), "Waiting for events…"))];
  },
  async response() {
    const [actions, safe] = await Promise.all([api("/api/actions"), api("/api/safelist")]);
    const acct = el("input", { placeholder: "Local Windows username" });
    const safeKind = select([["ip", "IP"], ["cidr", "CIDR"], ["domain", "Domain"], ["path", "Path"], ["user", "Account"], ["hash", "SHA-256"]]);
    const safeVal = el("input", { placeholder: "Value to protect" });
    const safeNote = el("input", { placeholder: "Note (optional)" });
    return [
      card("Approval queue", list(actions.map((a) => {
        const row = el("div", { className: "row" });
        if (a.status === "proposed") {
          row.append(
            button("Approve", async () => {
              if (confirm(`Run "${a.type.replace("_", " ")}" on ${a.target}?`)) {
                await post(`/api/actions/${a.id}/approve`);
              }
            }, a.id, true),
            button("Reject", () => post(`/api/actions/${a.id}/reject`), a.id));
        }
        if (a.status === "done" && a.type !== "stop_process") {
          row.append(button("Undo", () => post(`/api/actions/${a.id}/undo`), a.id));
        }
        const exp = a.expires_at ? ` · expires ${when(a.expires_at)}` : "";
        return el("li", { className: "item" },
          el("strong", { textContent: `${a.type.replace("_", " ")} — ${a.status}` }),
          el("p", { textContent: `${a.target}${exp}` }),
          el("p", { className: "muted small", textContent: `Proposed by ${a.proposed_by || "-"}${a.approved_by ? ` · approved by ${a.approved_by}` : ""}` }), row);
      }), "No actions. Propose one from an alert.")),
      card("Disable a local Windows account (approval-gated)",
        el("div", { className: "inline-row" }, field("Account name", acct),
          button("Propose disable", async () => {
            await post("/api/actions", { type: "disable_account", target: acct.value });
            acct.value = ""; toast("Added to Approval queue.");
          }, "disable-acct"))),
      card("Safe list (never blocked)",
        el("p", { className: "muted small", textContent:
          `Auto-protected: ${(safe.auto.host_ips || []).join(", ")}` +
          ((safe.auto.gateways || []).length ? ` · Gateway: ${safe.auto.gateways.join(", ")}` : "") +
          ((safe.auto.dns_servers || []).length ? ` · DNS: ${safe.auto.dns_servers.join(", ")}` : "") }),
        list((safe.entries || []).map((e) => el("li", { className: "item row" },
          el("span", { textContent: `${e.kind}: ${e.value}${e.note ? ` (${e.note})` : ""}` }),
          button("Remove", () => api(`/api/safelist/${e.kind}/${encodeURIComponent(e.value)}`, { method: "DELETE" }), e.value))),
        "No custom entries yet."),
        el("div", { className: "inline-row" }, field("Kind", safeKind), field("Value", safeVal), field("Note", safeNote),
          button("Add", async () => {
            await post("/api/safelist", { kind: safeKind.value, value: safeVal.value, note: safeNote.value });
            safeVal.value = ""; safeNote.value = "";
          }, "safe-add", true))),
    ];
  },
  async audit() {
    const data = await api("/api/audit");
    return [card("Ledger",
      el("div", { className: "row" },
        el("p", { className: data.intact ? "ok" : "critical", textContent: data.intact
          ? `✓ Verified ${data.checked} entries` : `✗ Tampering detected after entry ${data.checked}` }),
        action("Export anchor JSON", () => download("/api/audit/export"))),
      list(data.entries.map((e) => el("li", { className: "item" },
        el("strong", { textContent: `${e.seq}. ${e.event.replaceAll("_", " ")}` }),
        el("p", { className: "muted", textContent: `${e.actor} · ${when(e.ts)}` }),
        el("p", { textContent: Object.values(e.detail).join(" · ") }))), "Empty."))];
  },
  async health() {
    const [data, ueba] = await Promise.all([api("/api/overview"), api("/api/ueba")]);
    return [
      card("Data sources", list(data.collectors.map((c) => el("li", { className: "item" },
        el("div", { className: "row" }, el("strong", { textContent: c.name }),
          el("span", { className: `badge ${c.state === "running" ? "ok" : "high"}`, textContent: c.state })),
        el("p", { className: "muted", textContent: c.detail }))), "No monitors configured.")),
      (data.rule_errors || []).length ? card("Sigma rule load warnings",
        list(data.rule_errors.map((err) => el("li", { className: "item mono", textContent: err })), "None.")) : null,
      card("Behaviour analytics (UEBA)",
        el("p", { textContent: `${ueba.baselines} baseline(s), ${ueba.ready} ready (warmup: ${ueba.warmup_target} events), ${ueba.observations} total observation(s).` })),
      card("Queue", el("p", { textContent: `Events dropped because of overload: ${data.dropped_events}` })),
    ];
  },
};

async function showSignIn() {
  if (document.getElementById("signin")) return;
  needsAuthPause = true;
  const info = await fetch("/api/session", { headers: { Authorization: `Bearer ${token}` } })
    .then((r) => r.json()).catch(() => ({ needs_setup: false }));
  const setup = Boolean(info.needs_setup);
  const name = el("input", { id: "who", autocomplete: "username", required: true });
  const password = el("input", { id: "secret", type: "password", autocomplete: setup ? "new-password" : "current-password", required: true });
  const form = el("form", { className: "card signin" },
    el("h2", { textContent: setup ? "Create admin account" : "Sign in to RAKSHAK" }),
    setup ? el("p", { className: "muted small", textContent: "First launch requires an administrator password (10+ characters)." }) : null,
    field("User name", name), field("Password", password),
    el("button", { type: "submit", className: "primary", textContent: setup ? "Create & sign in" : "Sign in" }));
  form.onsubmit = async (event) => {
    event.preventDefault();
    try {
      if (setup) {
        await post("/api/users", { name: name.value, password: password.value, role: "admin" });
      }
      const reply = await post("/api/session", { name: name.value, password: password.value });
      sessionStorage.setItem("session", reply.session);
      location.reload();
    } catch (error) { toast(error.message); }
  };
  document.body.append(el("div", { id: "signin", role: "dialog", ariaModal: "true", ariaLabel: "Sign in" }, form));
  document.querySelector(".sidebar").inert = true;
  document.getElementById("main").inert = true;
  name.focus();
}

async function render() {
  const current = ++renderId;
  const [title, subtitle] = PAGES[page];
  document.getElementById("title").textContent = title;
  document.getElementById("subtitle").textContent = subtitle;
  document.querySelectorAll("#nav a").forEach((a) => {
    if (a.hash === `#${page}`) a.setAttribute("aria-current", "page");
    else a.removeAttribute("aria-current");
  });
  try {
    const nodes = await VIEWS[page]();
    if (current !== renderId) return;
    const focused = view.contains(document.activeElement) ? document.activeElement.dataset.key : null;
    view.classList.toggle("enter", view.dataset.page !== page);  // animate on page change only
    view.dataset.page = page;
    view.replaceChildren(...nodes.filter(Boolean));
    if (focused) view.querySelector(`[data-key="${CSS.escape(focused)}"]`)?.focus();
  } catch (error) {
    if (current === renderId) view.replaceChildren(card("Could not load", el("p", { textContent: error.message })));
  }
}

let pending = null;
function scheduleRender() {
  // Batch bursts of events; pages with forms are not redrawn under the user.
  if (pending || FORM_PAGES.has(page)) return;
  pending = setTimeout(() => { pending = null; render(); }, 800);
}

function connect() {
  if (needsAuthPause) return;
  const status = document.getElementById("conn");
  const socket = new WebSocket(`ws://${location.host}/ws`);
  socket.onopen = () => socket.send(`${token}\n${session}`);
  socket.onmessage = (message) => {
    const { type, data } = JSON.parse(message.data);
    if (type === "ready") { status.textContent = "Live"; status.classList.add("on"); scheduleRender(); }
    if (type === "alert") {
      if (data.count === 1) toast(`${data.severity.toUpperCase()}: ${data.title}`);
      scheduleRender();
    }
    if (type === "action" && page === "response") scheduleRender();
    if (type === "investigation") toast(`Agent ${data.step}/5 (${data.agent}): ${data.summary}`);
    if (type === "event" && page === "activity") scheduleRender();
    if (type === "job" && page === "scan" && !state.reportId) refreshJobs().catch(() => {});
  };
  socket.onclose = () => {
    status.textContent = needsAuthPause ? "Sign in required" : "Reconnecting…";
    status.classList.remove("on");
    if (!needsAuthPause) setTimeout(connect, 2000);
  };
}

Object.assign(PAGES, PATHS);
Object.assign(VIEWS, EXTRA_VIEWS);
document.getElementById("nav").append(...ORDER.map((key) => {
  const [title, , tint, path] = PAGES[key];
  const link = el("a", { href: `#${key}`, title }, icon(path, tint), el("span", { className: "label", textContent: title }));
  link.style.setProperty("--tint", tint);
  return link;
}));
window.addEventListener("hashchange", () => {
  const next = location.hash.slice(1);
  if (PAGES[next]) { page = next; render(); }
});
const root = document.documentElement;
root.dataset.theme = matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
document.getElementById("theme").onclick = () => {
  root.dataset.theme = root.dataset.theme === "dark" ? "light" : "dark";
};
document.getElementById("selftest").onclick = async () => {
  try { await post("/api/selftest"); toast("Test events sent. They are labelled Self-test."); }
  catch (error) { toast(error.message); }
};
connect();
render();
