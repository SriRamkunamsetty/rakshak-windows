"use strict";
// Pages for analysis and investigation. Helpers (el, card, api ...) come from app.js.

const state = { scanFile: null, lastResult: null, reportId: null, twin: null, answer: null,
  cve: null, subject: "", investigation: null, iocQuery: "", iocResults: null };

function field(label, control, hint) {
  const id = control.id || (control.id = `f${Math.random().toString(36).slice(2)}`);
  return el("div", { className: "field" }, el("label", { htmlFor: id, textContent: label }), control,
    hint ? el("p", { className: "muted small", textContent: hint }) : null);
}

function action(label, run, primary = false) {
  const node = el("button", { type: "button", textContent: label, className: primary ? "primary" : "" });
  node.onclick = async () => {
    node.disabled = true;
    try { await run(); } catch (error) { toast(error.message); } finally { node.disabled = false; }
  };
  return node;
}

const select = (options, value = "") => {
  const node = el("select", {}, ...options.map(([v, t]) => el("option", { value: v, textContent: t })));
  if (value) node.value = value;
  return node;
};

function upload(path, file) {
  const form = new FormData();
  form.append("file", file);
  return api(path, { method: "POST", body: form });
}

async function download(path, options = {}) {
  const response = await fetch(path, { ...options, headers: { ...authHeaders(), ...(options.headers || {}) } });
  if (!response.ok) throw new Error((await response.json().catch(() => ({}))).detail || "Export failed");
  const name = /filename="([^"]+)"/.exec(response.headers.get("content-disposition") || "")?.[1] || "rakshak";
  const link = el("a", { href: URL.createObjectURL(await response.blob()), download: name });
  link.click();
  setTimeout(() => URL.revokeObjectURL(link.href), 5000);
  toast(`Saved ${name}`);
}

function filePicker(label, accept, onPick) {
  const input = el("input", { type: "file", accept });
  input.onchange = async () => {
    if (!input.files.length) return;
    try { await onPick(input.files[0]); } catch (error) { toast(error.message); }
    input.value = "";
  };
  return field(label, input);
}

/* ---------- Scan and APK report ---------- */

async function jobItems() {
  const jobs = await api("/api/jobs");
  return list(jobs.map((job) => {
    const row = el("div", { className: "row" });
    if (job.status === "done") {
      row.append(action("Open report", async () => { state.reportId = job.id; await render(); }, true));
    }
    row.append(action("Delete", async () => {
      await api(`/api/jobs/${job.id}`, { method: "DELETE" });
      if (state.reportId === job.id) state.reportId = null;
      await render();
    }));
    return el("li", { className: "item" },
      el("div", { className: "row" }, el("strong", { textContent: job.name }),
        job.severity ? badge(job.severity) : el("span", { className: "badge", textContent: job.status })),
      el("p", { className: "muted", textContent: job.status === "done"
        ? `${job.source} · score ${job.score}/100 · ${when(job.created)}` : `${job.source} · ${job.step}` }),
      job.status === "running" ? el("progress", { ariaLabel: `Scanning ${job.name}` }) : null, row);
  }), "No APK scans yet.");
}

async function refreshJobs() {
  const holder = document.getElementById("jobs");
  if (holder) holder.replaceChildren(await jobItems());
}

function findingList(findings, empty) {
  return list(findings.map((f) => el("li", { className: `item edge-${f.severity}` },
    el("div", { className: "row" }, el("strong", { textContent: f.title }), badge(f.severity)),
    el("p", { textContent: f.why }), el("p", { textContent: `What to do: ${f.advice}` }),
    f.evidence.length ? el("details", {}, el("summary", { textContent:
      `Evidence (${f.evidence.length})${f.technique ? ` · ${f.technique}` : ""}` }),
      el("ul", { className: "mono" }, ...f.evidence.map((line) => el("li", { textContent: line })))) : null)), empty);
}

function fold(title, count, rows, open = false) {
  return el("details", { className: "card fold", open },
    el("summary", { textContent: `${title} (${count})` }),
    rows.length ? el("ul", { className: "mono" }, ...rows.map((r) => el("li", { textContent: r })))
      : el("p", { className: "muted", textContent: "None found." }));
}

function gauge(score, severity) {
  const ns = "http://www.w3.org/2000/svg";
  const svg = document.createElementNS(ns, "svg");
  svg.setAttribute("viewBox", "0 0 120 120");
  svg.setAttribute("class", `gauge ${severity}`);
  svg.setAttribute("role", "img");
  svg.setAttribute("aria-label", `Threat score ${score} out of 100`);
  for (const [cls, dash] of [["track", "327 327"], ["value", `${score * 3.27} 327`]]) {
    const ring = document.createElementNS(ns, "circle");
    Object.entries({ cx: 60, cy: 60, r: 52, class: cls, "stroke-dasharray": dash }).forEach(([k, v]) => ring.setAttribute(k, v));
    svg.append(ring);
  }
  const text = document.createElementNS(ns, "text");
  Object.entries({ x: 60, y: 70 }).forEach(([k, v]) => text.setAttribute(k, v));
  text.textContent = String(score);
  svg.append(text);
  return svg;
}

function apkReport(id, r) {
  const signer = r.certificate.signers.map((s) =>
    `${s.subject} | ${s.key_type.toUpperCase()} ${s.key_bits} | ${s.hash_algorithm} | ${s.valid_from} to ${s.valid_to} | SHA-256 ${s.sha256}`);
  const strings = r.strings;
  const certRows = [`Schemes: ${r.certificate.schemes.join(", ") || "none"}`, ...signer];
  const codeRows = [
    `${r.code.dex_files} DEX file(s), ${r.code.classes} classes, ${r.code.methods} method references`,
    ...r.native.map((n) => `${n.path} · ${n.arch} · ${n.jni_exports} JNI names`),
    ...r.embedded.map((x) => `Embedded program: ${x}`), ...r.high_entropy.map((x) => `Possibly encrypted: ${x}`),
    ...r.packers.map((x) => `Packer: ${x}`)];
  return [
    el("div", { className: "row" },
      action("← All scans", async () => { state.reportId = null; await render(); }),
      el("div", { className: "row" },
        action("PDF report", () => download(`/api/reports/${id}/pdf`), true),
        action("STIX 2.1", () => download(`/api/reports/${id}/stix`)),
        action("Sigma rule", () => download(`/api/reports/${id}/sigma`)))),
    el("section", { className: "card hero" }, gauge(r.threat_score, r.severity),
      el("div", {}, el("h2", { className: `verdict ${r.severity}`, textContent: r.verdict }),
        el("p", { textContent: `${r.app_name || "(no name)"} ${r.version_name} · ${r.package}` }),
        el("p", { className: "muted", textContent:
          `${r.confidence} confidence · security weakness score ${r.weakness_score}/100 · ${(r.file.size / 1048576).toFixed(2)} MB` }),
        el("p", { className: "muted mono", textContent: `SHA-256 ${r.file.sha256}` }))),
    card("Malware behaviour", findingList(r.threats, "No behaviour typical of malware was found in the readable code.")),
    card("Security weaknesses (not proof of malware)", findingList(r.weaknesses, "None found.")),
    fold("Permissions", r.permissions.length, r.permissions.map((p) => p.risk ? `⚠ ${p.name} — ${p.risk}` : p.name)),
    fold("Components", r.components.length, r.components.map((c) =>
      `${c.type} ${c.name}${c.exported ? " · exported" : ""}${c.permission ? ` · needs ${c.permission}` : ""}${c.links.length ? ` · ${c.links.join(" ")}` : ""}`)),
    fold("Certificate and signing", certRows.length, certRows),
    fold("Addresses and links", strings.urls.length + strings.ips.length,
      [...strings.urls, ...strings.ips].map((x) => `${x.value}  ← ${x.where}`)),
    fold("Secrets and email addresses", strings.secrets.length + strings.emails.length,
      [...strings.secrets.map((x) => `${x.kind}: ${x.value}  ← ${x.where}`), ...strings.emails.map((x) => `${x.value}  ← ${x.where}`)]),
    fold("Code and native libraries", codeRows.length, codeRows),
    card("Limits of this analysis", el("ul", {}, ...r.limitations.map((t) => el("li", { textContent: t })))),
  ];
}

function quickResult(result) {
  if (result.type === "log") {
    return card(`Imported ${result.name} as ${result.kind} log`,
      el("p", { textContent: `${result.events} lines read. Matches appear under Alerts and Incidents.` }),
      list(result.findings.map((f) => el("li", { className: "item" },
        el("div", { className: "row" }, el("strong", { textContent: f.title }), badge(f.severity)),
        el("p", { textContent: `${f.entity} · ${f.count}× · ${f.why}` }))),
      result.kind === "auth" ? "Sign-in and command rules run live; check Alerts." : "No matches."));
  }
  return card(`Quick check: ${result.name}`,
    el("p", {}, badge(result.severity), ` indicator score ${result.score}/100`),
    el("p", { className: "muted mono", textContent: `SHA-256 ${result.sha256}` }),
    list(result.findings.map((f) => el("li", { className: "item" },
      el("strong", { textContent: f.label }), el("p", { textContent: f.meaning }))), "No known indicators found."),
    ...result.notes.map((n) => el("p", { textContent: n })),
    el("p", { className: "muted", textContent: result.limitations }));
}

const EXTRA_VIEWS = {
  async scan() {
    if (state.reportId) return apkReport(state.reportId, await api(`/api/reports/${state.reportId}`));
    const kind = select([["auto", "Detect automatically"], ["auth", "Sign-in / commands"], ["web", "Web server"],
      ["dns", "DNS"], ["database", "Database"], ["email", "Email"], ["cloud", "AWS CloudTrail"],
      ["users", "User activity CSV"], ["connections", "Connections CSV"]]);
    const jobs = el("div", { id: "jobs" }, await jobItems());
    const emu = await api("/api/android-sandbox/status").catch(() => ({ ready: false, note: "Unavailable" }));
    return [
      card("Check an APK, program or log",
        el("div", { className: "drop" },
          filePicker("Choose a file (100 MB maximum). It is read, never run.", "", async (file) => {
            toast(`Uploading ${file.name}…`);
            const result = await upload(`/api/scan?kind=${kind.value}`, file);
            state.lastResult = result.type === "job" ? null : result;
            await render();
          })),
        field("Log type (for .log, .txt, .csv, .json)", kind)),
      state.lastResult ? quickResult(state.lastResult) : null,
      card("APK scans", jobs),
      card("Android dynamic sandbox (adb emulator)",
        el("p", { className: emu.ready ? "ok" : "muted", textContent: emu.note })),
      card("Open a suspicious file in Windows Sandbox",
        el("p", { textContent: "Runs in a throw-away virtual machine with no network. APK files need an Android emulator instead." }),
        filePicker("File to open in the sandbox", "", async (file) => {
          if (confirm(`Open ${file.name} inside Windows Sandbox?`)) toast((await upload("/api/sandbox", file)).message);
        })),
    ];
  },

  async incidents() {
    const { incidents } = await api("/api/graph");
    const org = {};
    const form = el("details", { className: "card fold" }, el("summary", { textContent: "Details for CERT-In drafts" }),
      ...[["organisation", "Organisation"], ["contact", "Contact person"], ["email", "Email"], ["phone", "Phone"],
        ["system", "Affected system"], ["impact", "Impact"], ["actions", "Actions taken"]].map(([key, label]) => {
        const input = el("input", { value: sessionStorage.getItem(`org-${key}`) || "" });
        input.oninput = () => sessionStorage.setItem(`org-${key}`, input.value);
        org[key] = input;
        return field(label, input);
      }));
    if (!incidents.length) return [card("Incidents", el("p", { className: "muted",
      textContent: "No open alerts to connect. Self-test alerts are not included." }))];
    return [form, ...incidents.map((inc, index) => card(`Incident ${index + 1} · ${inc.alerts.length} alert(s)`,
      el("p", {}, badge(inc.severity), ` ${inc.techniques.join(" ")}`),
      el("p", { className: "muted", textContent: inc.shared.length
        ? `Connected by: ${inc.shared.join(", ")}` : "Single alert, not linked to others." }),
      inc.alerts.length > 1 ? incidentGraph(inc) : null,
      el("ol", {}, ...inc.alerts.map((a) => el("li", { textContent: `${when(a.first_seen)} — ${a.title} (${a.entity})` }))),
      action("Draft CERT-In report", () => download("/api/certin", { method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ alert_ids: inc.alerts.slice(0, 50).map((a) => a.id),
          organisation: Object.fromEntries(Object.entries(org).map(([k, v]) => [k, v.value])) }) }))))];
  },

  async intel() {
    const data = await api("/api/intel");
    const q = el("input", { value: state.iocQuery, placeholder: "IP, domain or SHA-256 hash" });
    q.oninput = () => { state.iocQuery = q.value; };
    const extProvider = select([["misp", "MISP"], ["otx", "AlienVault OTX"]]);
    const extUrl = el("input", { placeholder: "https://misp.example.org (MISP only)" });
    const extKey = el("input", { type: "password", autocomplete: "off", placeholder: "API key" });
    return [
      card("Search indicators",
        el("div", { className: "inline-row" }, field("Query", q),
          action("Search", async () => {
            state.iocResults = await api(`/api/intel/search?q=${encodeURIComponent(q.value)}`);
            await render();
          }, true)),
        state.iocResults ? list(state.iocResults.map((r) =>
          el("li", { className: "item row" }, el("span", { className: "mono", textContent: r.value }),
            el("span", { className: "muted", textContent: r.source }))), "No matching indicators.") : null),
      card("Indicators loaded", list(Object.entries(data.sources).map(([name, count]) =>
        el("li", { className: "item row" }, el("span", { textContent: name }), el("strong", { textContent: `${count}` }))),
      "None yet. Import a list or update a feed.")),
      card("Import your own list", el("p", { textContent: "Text, CSV or STIX 2 JSON with IP addresses, domains or file hashes. New connections, DNS queries and scans are checked against it." }),
        filePicker("Indicator file", ".txt,.csv,.json", async (file) => {
          toast(`Added ${(await upload("/api/intel", file)).added} indicators`); await render();
        })),
      card("Public feeds (downloads from the internet)", ...data.feeds.map((name) =>
        action(`Update ${name}`, async () => {
          const { added } = await post(`/api/intel/feed?name=${encodeURIComponent(name)}`);
          toast(added ? `Synced ${added} indicators` : "The feed is currently empty");
          await render();
        }))),
      card("Connect MISP or AlienVault OTX (optional)",
        el("div", { className: "inline-row" }, field("Provider", extProvider), field("Server URL", extUrl), field("API key", extKey),
          action("Sync now", async () => {
            const { added } = await post("/api/intel/external", { provider: extProvider.value, url: extUrl.value, key: extKey.value });
            toast(`Synced ${added} indicators`); extKey.value = ""; await render();
          }))),
    ];
  },

  async cve() {
    const show = (result) => { state.cve = result; return render(); };
    const results = state.cve ? card(`${state.cve.findings.length} match(es) in ${state.cve.checked} item(s)`,
      list(state.cve.findings.map((f) => el("li", { className: "item" },
        el("div", { className: "row" }, el("strong", { textContent: f.package }),
          el("span", { className: `badge ${f.exploited ? "critical" : "medium"}`, textContent: f.exploited ? "exploited in the wild" : f.severity })),
        el("p", { textContent: `${f.cves.join(", ") || f.id} — ${f.summary}` }),
        el("p", { className: "muted", textContent: `Match: ${f.match}${f.action ? ` · ${f.action}` : ""}` }))),
      "No known vulnerabilities matched.")) : null;
    return [
      card("Programs installed on this PC",
        el("p", { textContent: "Downloads CISA's list of actively exploited flaws and matches names on this PC. Your program list is not sent anywhere. Name matches must be checked against your version." }),
        action("Check installed programs", async () => show(await post("/api/cve/programs")), true)),
      card("Software project (exact versions)",
        el("p", { textContent: "requirements.txt, package-lock.json or CycloneDX SBOM. Package names and versions are sent to osv.dev." }),
        filePicker("Inventory file", ".txt,.json", async (file) => show(await upload("/api/cve/packages", file)))),
      results,
    ];
  },

  async twin() {
    const saved = state.twin || { nodes: "laptop | \nfile server | 445, 3389 | critical\nweb server | 443, 22",
      links: "laptop - web server\nweb server - file server", entry: "laptop", result: null };
    state.twin = saved;
    const nodes = el("textarea", { rows: 6, value: saved.nodes });
    const links = el("textarea", { rows: 4, value: saved.links });
    const entry = el("input", { value: saved.entry });
    for (const [key, input] of [["nodes", nodes], ["links", links], ["entry", entry]]) {
      input.oninput = () => { saved[key] = input.value; };
    }
    const run = async () => {
      const parsed = nodes.value.split("\n").filter((l) => l.trim()).map((line) => {
        const [name, ports = "", flag = ""] = line.split("|").map((p) => p.trim());
        return { name, ports: ports.split(",").map(Number).filter((p) => p > 0 && p < 65536), critical: /crit/i.test(flag) };
      });
      const pairs = links.value.split("\n").filter((l) => l.trim()).map((l) => l.split(" - ").map((p) => p.trim()));
      saved.result = await post("/api/twin", { nodes: parsed, links: pairs, entry: entry.value.trim() });
      await render();
    };
    const r = saved.result;
    return [
      card("Describe your network (a what-if model, nothing is touched)",
        field("Machines: name | open ports | critical", nodes),
        field("Connections: one per line, as  a - b", links),
        field("Where the attacker starts", entry),
        el("div", { className: "row" },
          action("Add this PC's real open ports", async () => {
            const pc = await api("/api/twin/this-pc");
            saved.nodes = `${saved.nodes}\n${pc.name} | ${pc.ports.join(", ")} | critical`;
            await render();
          }),
          action("Simulate attack", run, true))),
      r ? card(`Attacker could reach ${r.reached} of ${r.total} machines (${r.critical_reached} critical)`,
        list(r.paths.map((p) => el("li", { className: "item" }, el("strong", { textContent: p.target }),
          el("p", { textContent: p.path.join("  →  ") }))), "The attacker cannot move from the entry point."),
        el("h3", { textContent: "Best single defences" }),
        list(r.defences.map((d) => el("li", { className: "item", textContent:
          `${d.action}: protects ${d.machines_saved} machine(s), ${d.critical_saved} critical` })), "Nothing to block.")) : null,
    ];
  },

  async assistant() {
    const [alerts, jobs, settings, ollama] = await Promise.all([
      api("/api/alerts"), api("/api/jobs"), api("/api/settings/ai"),
      api("/api/settings/ai/ollama").catch(() => ({ available: false, models: [] })),
    ]);
    const options = [...jobs.filter((j) => j.status === "done").map((j) => [`report:${j.id}`, `APK: ${j.name}`]),
      ...alerts.slice(0, 50).map((a) => [`alert:${a.id}`, `Alert: ${a.title} (${a.entity})`])];
    if (!options.length) return [card("Assistant", el("p", { className: "muted", textContent: "Scan an APK or wait for an alert first." }))];
    const subject = select(options, state.subject);
    const question = el("textarea", { rows: 3, placeholder: "What should I do first?" });
    const chosen = () => { const [kind, id] = subject.value.split(":"); return { kind, id, question: question.value }; };
    const output = el("div", { className: "answer", role: "status" }, state.answer || "");
    const sent = el("pre", { className: "mono" });
    const active = settings.provider || "ollama";
    let helper = "Add your own API key (OpenAI, Gemini, Anthropic, OpenAI-compatible) or choose Ollama under Settings.";
    if (active === "ollama" && ollama.available) {
      helper = "Runs locally via Ollama (no data leaves this PC).";
    } else if (active === "ollama" && settings.fallback_provider) {
      helper = `Ollama not running — Ask AI will fall back to ${settings.fallback_provider}.`;
    } else if (active === "ollama") {
      helper = "Ollama not detected on 127.0.0.1:11434. Configure a fallback API provider under Settings, or click Explain offline.";
    } else if (settings.has_key || active === "openai_compatible") {
      helper = `Sends the finding below to ${active}. Inspect it first.`;
    }
    subject.onchange = () => {
      state.subject = subject.value;
      state.answer = null;
      output.textContent = "";
      sent.textContent = "";
    };
    return [card("Explain a finding", field("About", subject),
      action("Explain offline", async () => {
        const reply = await post("/api/explain", chosen());
        state.answer = reply.text; output.textContent = reply.text; sent.textContent = reply.context;
      }, true),
      field("Ask AI provider (Ollama or BYO API fallback)", question, helper),
      action("Show what would be sent", async () => { sent.textContent = (await post("/api/explain", chosen())).context; }),
      action("Ask AI", async () => {
        output.textContent = "Waiting for the provider…";
        const reply = await post("/api/assistant", chosen()).catch((e) => { output.textContent = ""; throw e; });
        const note = reply.fallback_used ? `\n\n(Answered via fallback API: ${reply.used_provider})` : "";
        state.answer = reply.answer + note; output.textContent = state.answer;
      }), output, el("details", {}, el("summary", { textContent: "Data for this finding" }), sent))];
  },

  async settings() {
    const session = await api("/api/session");
    if (session.user.role !== "admin") return [card("Settings", el("p", { textContent: "Only an administrator can change settings." }))];
    const [users, ai] = await Promise.all([api("/api/users"), api("/api/settings/ai")]);
    const name = el("input", { autocomplete: "off" });
    const password = el("input", { type: "password", autocomplete: "new-password" });
    const role = select([["admin", "Administrator"], ["approver", "Approver"], ["analyst", "Analyst"], ["viewer", "Viewer"]], users.length ? "viewer" : "admin");
    const provider = select([
      ["ollama", "Ollama (local, offline)"],
      ["openai", "OpenAI (ChatGPT API)"],
      ["gemini", "Google (Gemini API)"],
      ["anthropic", "Anthropic (Claude API)"],
      ["openai_compatible", "OpenAI-compatible (OpenRouter / Groq / custom)"],
    ], ai.provider || "ollama");
    const model = el("input", { value: ai.model || "", placeholder: "Leave empty for the default" });
    const baseUrl = el("input", { value: ai.base_url || "", placeholder: "https://api.openai.com/v1 (for OpenAI-compatible)" });
    const key = el("input", { type: "password", autocomplete: "off", placeholder: ai.has_key ? "Saved. Leave blank to keep." : "API key (not needed for Ollama)" });
    const clearKey = el("input", { type: "checkbox" });
    const fbProvider = select([
      ["", "None (offline only if Ollama is absent)"],
      ["openai", "OpenAI"],
      ["gemini", "Google Gemini"],
      ["anthropic", "Anthropic Claude"],
      ["openai_compatible", "OpenAI-compatible API"],
    ], ai.fallback_provider || "");
    const fbModel = el("input", { value: ai.fallback_model || "", placeholder: "Optional fallback model" });
    const fbBaseUrl = el("input", { value: ai.fallback_base_url || "", placeholder: "Optional HTTPS base URL" });
    const fbKey = el("input", { type: "password", autocomplete: "off", placeholder: ai.has_fallback_key ? "Saved. Leave blank to keep." : "Fallback API key" });
    const clearFbKey = el("input", { type: "checkbox" });
    return [
      card("Accounts", el("p", { className: "muted", textContent: "With no accounts (unless --require-auth is set), the signed-in Windows user is the administrator. Creating one turns on sign-in." }),
        list(users.map((u) => el("li", { className: "item row" }, el("span", { textContent: `${u.name} · ${u.role}` }),
          action("Remove", async () => {
            await api(`/api/users/${u.name}`, { method: "DELETE" });
            if (u.name === session.user.name || users.length === 1) location.reload();
            else await render();
          }))), "No accounts."),
        field("User name", name), field("Password (10+ characters)", password), field("Role", role),
        action("Save account", async () => {
          const first = !users.length;
          await post("/api/users", { name: name.value, password: password.value, role: role.value });
          toast("Account saved");
          if (first) location.reload(); else await render();
        }, true)),
      card("AI provider & API fallback (optional)",
        field("Primary provider", provider),
        field("Model", model),
        field("Custom Base URL (OpenAI-compatible)", baseUrl),
        field("API key", key, "Encrypted with Windows DPAPI. Blank keeps the saved key."),
        el("label", { className: "small" }, clearKey, " Clear saved primary API key"),
        el("h3", { textContent: "Fallback API (used automatically if Ollama is not running)" }),
        field("Fallback provider", fbProvider),
        field("Fallback model", fbModel),
        field("Fallback Base URL", fbBaseUrl),
        field("Fallback API key", fbKey, "Encrypted with Windows DPAPI. Blank keeps the saved key."),
        el("label", { className: "small" }, clearFbKey, " Clear saved fallback API key"),
        el("div", { className: "row" },
          action("Save AI settings", async () => {
            await post("/api/settings/ai", {
              provider: provider.value, model: model.value, base_url: baseUrl.value,
              key: key.value, clear_key: clearKey.checked,
              fallback_provider: fbProvider.value, fallback_model: fbModel.value,
              fallback_base_url: fbBaseUrl.value, fallback_key: fbKey.value,
              clear_fallback_key: clearFbKey.checked,
            });
            toast("AI settings saved"); await render();
          }, true),
          action("Test primary", async () => {
            const info = await post("/api/settings/ai/test", { target: "primary" });
            toast(info.detail || "Connected");
          }),
          action("Test fallback", async () => {
            const info = await post("/api/settings/ai/test", { target: "fallback" });
            toast(info.detail || "Connected");
          }),
          action("Check local Ollama", async () => {
            const info = await api("/api/settings/ai/ollama");
            toast(info.available ? `Ollama models: ${info.models.join(", ") || "(none pulled)"}` : "Ollama not running on 127.0.0.1:11434");
          }))),
    ];
  },
};

function incidentGraph(incident) {
  const ns = "http://www.w3.org/2000/svg";
  const make = (tag, attrs, text) => {
    const node = document.createElementNS(ns, tag);
    Object.entries(attrs).forEach(([k, v]) => node.setAttribute(k, v));
    if (text) node.textContent = text;
    return node;
  };
  const alerts = incident.alerts.slice(0, 12);
  const svg = make("svg", { viewBox: "0 0 640 300", class: "graph", "aria-hidden": "true" });
  const hub = incident.shared[0] || alerts[0].entity;
  alerts.forEach((a, i) => {
    const angle = (i / alerts.length) * 2 * Math.PI - Math.PI / 2;
    const x = 320 + Math.cos(angle) * 220, y = 150 + Math.sin(angle) * 110;
    svg.append(make("line", { x1: 320, y1: 150, x2: x, y2: y }),
      make("circle", { cx: x, cy: y, r: 14, class: a.severity }),
      make("text", { x, y: y + 30 }, a.title.slice(0, 28)));
  });
  svg.append(make("circle", { cx: 320, cy: 150, r: 30, class: "hub" }), make("text", { x: 320, y: 196 }, hub.slice(-34)));
  return svg;
}
