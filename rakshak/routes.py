"""All data routes. The middleware in `api` has already checked the launch token and user."""

from __future__ import annotations

import base64
import datetime as dt
import sys
import time
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

from fastapi import Depends, FastAPI, HTTPException, Request, Response, UploadFile
from fastapi.concurrency import run_in_threadpool
from pydantic import BaseModel, Field

from . import (
    agents,
    assistant,
    cve,
    graph,
    intel,
    loganalysis,
    mitre,
    reports,
    sandbox,
    twin,
)
from .apk import diff as apk_diff
from .apk import sandbox_android
from .audit import AuditLog, dpapi
from .auth import Accounts, User
from .collectors import Collector
from .config import MAX_UPLOAD_BYTES, Paths
from .engine import Engine
from .jobs import JobQueue
from .models import Event, Kind, new_id
from .net import NetworkError
from .response import ActionError, Responder
from .safelist import SafeList
from .scanner import parse_log, scan_file
from .storage import Store
from .ueba import BehaviourEngine

LOG_SUFFIXES = (".log", ".txt", ".csv", ".json", ".jsonl")


@dataclass
class Services:
    store: Store
    engine: Engine
    audit: AuditLog
    responder: Responder
    accounts: Accounts
    jobs: JobQueue
    paths: Paths
    collectors: Sequence[Collector]
    safelist: SafeList | None = None
    ueba: BehaviourEngine | None = None
    rule_errors: Sequence[str] = ()


class StatusChange(BaseModel):
    status: Literal["open", "resolved", "false_positive"]


class ActionRequest(BaseModel):
    type: Literal["block_ip", "stop_process", "quarantine", "disable_account"]
    target: str = Field(min_length=1, max_length=1024)
    ttl_seconds: int = Field(default=0, ge=0, le=30 * 86400)


class SafeListEntry(BaseModel):
    kind: Literal["ip", "cidr", "domain", "hash", "path", "user", "process"]
    value: str = Field(min_length=1, max_length=512)
    note: str = Field(default="", max_length=200)


class Login(BaseModel):
    name: str = Field(max_length=32)
    password: str = Field(max_length=256)


class NewUser(Login):
    role: Literal["viewer", "analyst", "approver", "admin"]


class Node(BaseModel):
    name: str = Field(min_length=1, max_length=64)
    ports: list[int] = Field(default_factory=list, max_length=100)
    critical: bool = False


class TwinModel(BaseModel):
    nodes: list[Node] = Field(min_length=1, max_length=twin.MAX_NODES)
    links: list[tuple[str, str]] = Field(default_factory=list, max_length=2000)
    entry: str


class Subject(BaseModel):
    kind: Literal["alert", "report"]
    id: str = Field(max_length=64)
    question: str = Field(default="", max_length=2000)


class AiSettings(BaseModel):
    provider: Literal["anthropic", "gemini", "openai", "openai_compatible", "ollama"]
    model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    base_url: str = Field(default="", max_length=300)
    key: str = Field(default="", max_length=300)
    clear_key: bool = False
    fallback_provider: Literal["", "anthropic", "gemini", "openai", "openai_compatible"] = ""
    fallback_model: str = Field(default="", max_length=120, pattern=r"^[A-Za-z0-9._:/-]*$")
    fallback_base_url: str = Field(default="", max_length=300)
    fallback_key: str = Field(default="", max_length=300)
    clear_fallback_key: bool = False


class AiTestRequest(BaseModel):
    target: Literal["primary", "fallback"] = "primary"


class CertIn(BaseModel):
    alert_ids: list[str] = Field(min_length=1, max_length=50)
    organisation: dict[str, str] = Field(default_factory=dict)


class DiffRequest(BaseModel):
    old_id: str = Field(max_length=64)
    new_id: str = Field(max_length=64)


class ExternalIntel(BaseModel):
    provider: Literal["misp", "otx"]
    url: str = Field(default="", max_length=300)
    key: str = Field(min_length=1, max_length=300)


def _need(role: str) -> Any:
    def check(request: Request) -> User:
        user: User = request.state.user
        if not user.allows(role):
            raise HTTPException(403, f"This needs the {role} role")
        return user

    return Depends(check)


VIEWER, ANALYST, APPROVER, ADMIN = (
    _need("viewer"), _need("analyst"), _need("approver"), _need("admin")
)


def _download(content: bytes | str, filename: str, media: str) -> Response:
    return Response(content, media_type=media,
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


async def _read(file: UploadFile) -> tuple[str, bytes]:
    content = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(content) > MAX_UPLOAD_BYTES:
        raise HTTPException(413, "File is too large")
    return Path(file.filename or "upload").name[:200], content


def register(app: FastAPI, s: Services) -> None:
    for group in (_session, _monitoring, _analysis, _investigation, _exports):
        group(app, s)


def _session(app: FastAPI, s: Services) -> None:
    @app.get("/api/session")
    def session(request: Request) -> dict[str, Any]:
        user = s.accounts.user_for(request.headers.get("x-session", ""))
        return {"accounts": s.accounts.enabled(),
                "needs_setup": s.accounts.needs_setup(),
                "user": {"name": user.name, "role": user.role} if user else None}

    @app.post("/api/session")
    def login(body: Login) -> dict[str, str]:
        token, user = s.accounts.login(body.name, body.password)
        s.audit.record(user.name, "signed_in", {})
        return {"session": token}

    @app.get("/api/users", dependencies=[ADMIN])
    def users() -> list[dict[str, str]]:
        return s.accounts.list()

    @app.post("/api/users")
    def save_user(body: NewUser, request: Request) -> dict[str, bool]:
        if s.accounts.needs_setup():
            actor_name = "first-run-setup"
        else:
            user: User | None = getattr(request.state, "user", None)
            if not user or not user.allows("admin"):
                raise HTTPException(403, "This needs the admin role")
            actor_name = user.name
        s.accounts.save(body.name, body.password, body.role)
        s.audit.record(actor_name, "account_saved", {"name": body.name, "role": body.role})
        return {"ok": True}

    @app.delete("/api/users/{name}")
    def delete_user(name: str, user: User = ADMIN) -> dict[str, bool]:
        s.accounts.delete(name)
        s.audit.record(user.name, "account_deleted", {"name": name})
        return {"ok": True}


def _monitoring(app: FastAPI, s: Services) -> None:
    store = s.store

    @app.get("/api/overview")
    def overview() -> dict[str, Any]:
        live = [a for a in store.alerts(1000) if a.status == "open"]
        return {"open_alerts": len(live),
                "by_severity": Counter(a.severity.value for a in live),
                "by_technique": Counter(a.technique for a in live).most_common(8),
                "collectors": [c.status() for c in s.collectors],
                "dropped_events": s.engine.dropped,
                "rule_errors": list(s.rule_errors)}

    @app.get("/api/mitre")
    def mitre_map() -> dict[str, Any]:
        return mitre.matrix(store.alerts(500))

    @app.get("/api/ueba")
    def ueba_status() -> dict[str, Any]:
        if not s.ueba:
            return {"baselines": 0, "ready": 0, "warmup_target": 25,
                    "observations": 0, "entries": []}
        return s.ueba.summary()

    @app.get("/api/alerts")
    def alerts() -> list[dict[str, Any]]:
        return [a.to_dict() for a in store.alerts()]

    @app.post("/api/alerts/{alert_id}/status")
    def set_status(alert_id: str, change: StatusChange, user: User = ANALYST) -> dict[str, Any]:
        alert = store.alert(alert_id)
        if not alert:
            raise HTTPException(404, "Alert not found")
        alert.status = change.status
        store.save_alert(alert)
        s.audit.record(user.name, "alert_status", {"alert": alert_id, "status": change.status})
        return alert.to_dict()

    @app.get("/api/events")
    def events() -> list[dict[str, Any]]:
        return store.recent_events()

    @app.get("/api/actions")
    def actions() -> list[dict[str, Any]]:
        return store.actions()

    @app.post("/api/actions")
    def propose(body: ActionRequest, user: User = ANALYST) -> dict[str, Any]:
        return s.responder.propose(body.type, body.target, user.name,
                                   ttl_seconds=body.ttl_seconds)

    @app.post("/api/actions/{action_id}/{verb}")
    def decide(action_id: str, verb: Literal["approve", "reject", "undo"],
               user: User = APPROVER) -> dict[str, Any]:
        if verb == "approve":
            return s.responder.approve(action_id, user.name)
        if verb == "reject":
            return s.responder.reject(action_id, user.name)
        return s.responder.undo(action_id, user.name)

    @app.get("/api/safelist")
    def get_safelist() -> dict[str, Any]:
        if not s.safelist:
            return {"auto": {}, "entries": []}
        return {"auto": s.safelist.auto_protected(), "entries": s.safelist.list()}

    @app.post("/api/safelist")
    def add_safelist(body: SafeListEntry, user: User = ADMIN) -> dict[str, Any]:
        if not s.safelist:
            raise HTTPException(409, "Safe list unavailable")
        try:
            entry = s.safelist.add(body.kind, body.value, body.note)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        s.audit.record(user.name, "safelist_added", {"kind": body.kind, "value": entry["value"]})
        return entry

    @app.delete("/api/safelist/{kind}/{value:path}")
    def delete_safelist(kind: str, value: str, user: User = ADMIN) -> dict[str, bool]:
        if s.safelist:
            s.safelist.remove(kind, value)
            s.audit.record(user.name, "safelist_removed", {"kind": kind, "value": value})
        return {"ok": True}

    @app.post("/api/investigations/{alert_id}")
    def run_investigation(alert_id: str, user: User = ANALYST) -> dict[str, Any]:
        try:
            dossier = agents.investigate(alert_id, store, s.engine, s.safelist)
        except KeyError as error:
            raise HTTPException(404, str(error)) from error
        s.audit.record(user.name, "investigation_run", {"alert": alert_id, "id": dossier["id"]})
        return dossier

    @app.get("/api/investigations")
    def list_investigations() -> list[dict[str, Any]]:
        return store.all("investigation", 50)

    @app.post("/api/selftest")
    def selftest(user: User = ANALYST) -> dict[str, int]:
        """Send clearly labelled test events through the real detection path."""
        now = time.time()
        samples = [Event(Kind.LOGON_FAILED, "Self-test", f"TEST failed sign-in {i + 1}",
                         {"ip": "203.0.113.9", "user": "test-user"}, now + i) for i in range(5)]
        samples.append(Event(Kind.FILE_NEW, "Self-test", "TEST disguised file",
                             {"path": r"C:\Test\invoice.pdf.exe"}))
        for sample in samples:
            s.engine.submit(sample)
        s.audit.record(user.name, "self_test", {})
        return {"sent": len(samples)}

    @app.get("/api/audit")
    def ledger() -> dict[str, Any]:
        intact, checked = s.audit.verify()
        return {"intact": intact, "checked": checked, "entries": s.audit.entries()}

    @app.get("/api/audit/export")
    def export_audit(format: str = "json", user: User = VIEWER) -> Response:
        intact, checked = s.audit.verify()
        entries = s.audit.entries(limit=100_000)
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M")
        if format.lower() == "csv":
            return _download(reports.audit_export_csv(entries, intact, checked),
                             f"rakshak-audit-{stamp}.csv", "text/csv; charset=utf-8")
        return _download(reports.audit_export_json(entries, intact, checked),
                         f"rakshak-audit-{stamp}.json", "application/json")


def _import_log(s: Services, name: str, text: str, kind: str) -> dict[str, Any]:
    kind = loganalysis.detect_type(text) if kind == "auto" else kind
    source = f"Import: {name}"
    if kind == "auth":
        events = parse_log(text, source)
        s.engine.ingest(events)
        return {"type": "log", "name": name, "kind": kind, "events": len(events), "findings": []}
    results = loganalysis.analyse(text, kind)
    for finding, count, example in results:
        s.engine.raise_finding(finding, source, example, count)
    return {"type": "log", "name": name, "kind": kind, "events": len(text.splitlines()),
            "findings": loganalysis.describe(results)}


def _analysis(app: FastAPI, s: Services) -> None:
    @app.post("/api/scan")
    async def scan(file: UploadFile, kind: str = "auto",
                   user: User = ANALYST) -> dict[str, Any]:
        name, content = await _read(file)
        if kind != "auto" and kind != "auth" and kind not in loganalysis.ANALYSERS:
            raise HTTPException(422, "Unknown log type")
        s.audit.record(user.name, "file_scanned", {"name": name})
        if name.lower().endswith(".apk"):
            job = await run_in_threadpool(s.jobs.submit_upload, name, content)
            return {"type": "job", "id": job["id"], "name": name}
        if name.lower().endswith(LOG_SUFFIXES):
            return await run_in_threadpool(
                _import_log, s, name, content.decode("utf-8-sig", "replace"), kind)
        try:
            report = await run_in_threadpool(scan_file, name, content)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error
        return {"type": "file", **report}

    @app.get("/api/jobs")
    def jobs() -> list[dict[str, Any]]:
        return s.store.all("job", 100)

    @app.delete("/api/jobs/{job_id}")
    def delete_job(job_id: str, user: User = ANALYST) -> dict[str, bool]:
        s.store.remove("job", job_id)
        s.store.remove("report", job_id)
        s.audit.record(user.name, "scan_deleted", {"id": job_id})
        return {"ok": True}

    @app.get("/api/reports/{job_id}")
    def report(job_id: str) -> dict[str, Any]:
        return _report(s, job_id)

    @app.post("/api/sandbox")
    async def open_sandbox(file: UploadFile, user: User = ADMIN) -> dict[str, str]:
        name, content = await _read(file)
        try:
            if not sandbox.available():
                raise sandbox.SandboxError(
                    "Windows Sandbox is not available. Enable it under 'Turn Windows features "
                    "on or off' (Windows Pro, Enterprise or Education).")
            config = await run_in_threadpool(sandbox.prepare, s.paths.sandbox, name, content)
            await run_in_threadpool(sandbox.launch, config)
        except sandbox.SandboxError as error:
            raise ActionError(str(error)) from error
        s.audit.record(user.name, "sandbox_opened", {"name": name})
        return {"message": "Sandbox is starting. It has no network and is erased when closed."}

    @app.get("/api/android-sandbox/status")
    def android_sandbox_status() -> dict[str, Any]:
        return sandbox_android.status()

    @app.post("/api/apk/diff")
    def diff_apks(body: DiffRequest) -> dict[str, Any]:
        old = _report(s, body.old_id)
        new = _report(s, body.new_id)
        if old["type"] != "apk" or new["type"] != "apk":
            raise HTTPException(422, "Both reports must be APK analyses")
        return apk_diff.diff_reports(old, new)


def _report(s: Services, job_id: str) -> dict[str, Any]:
    found = s.store.get("report", job_id)
    if not found:
        raise HTTPException(404, "Report not found")
    return found


def _ai_settings(s: Services) -> dict[str, Any]:
    return s.store.get("setting", "ai") or {}


def _protect(value: str) -> str:
    raw = value.encode()
    return base64.b64encode(dpapi(raw, protect=True) if sys.platform == "win32" else raw).decode()


def _unprotect(value: str) -> str:
    raw = base64.b64decode(value)
    return (dpapi(raw, protect=False) if sys.platform == "win32" else raw).decode()


def _subject(s: Services, body: Subject) -> dict[str, Any]:
    if body.kind == "alert":
        alert = s.store.alert(body.id)
        if not alert:
            raise HTTPException(404, "Alert not found")
        return alert.to_dict()
    found = _report(s, body.id)
    if found["type"] != "apk":
        raise HTTPException(422, "Explanations are available for alerts and APK reports")
    return found


def _online(operation: Any, *args: Any, **kwargs: Any) -> Any:
    try:
        return operation(*args, **kwargs)
    except NetworkError as error:
        raise HTTPException(502, str(error)) from error
    except ValueError as error:
        raise HTTPException(422, str(error)) from error


def _investigation(app: FastAPI, s: Services) -> None:
    store = s.store

    @app.get("/api/graph")
    def incidents() -> dict[str, Any]:
        return graph.build(store.alerts(500))

    @app.get("/api/intel")
    def indicators() -> dict[str, Any]:
        return {"sources": Counter(store.iocs().values()), "feeds": list(intel.FEEDS),
                "feed_status": store.feed_statuses()}

    @app.get("/api/intel/search")
    def search_indicators(q: str = "") -> list[dict[str, str]]:
        if not q.strip():
            return []
        return store.search_iocs(q, limit=100)

    @app.post("/api/intel/external")
    def sync_external_intel(body: ExternalIntel, user: User = ADMIN) -> dict[str, int]:
        if body.provider == "misp":
            if not body.url.startswith("https://"):
                raise HTTPException(422, "MISP URL must use https://")
            added = _online(intel.fetch_misp, store, body.url, body.key)
        else:
            added = _online(intel.fetch_otx, store, body.key)
        s.audit.record(user.name, "intel_external", {"provider": body.provider, "added": added})
        return {"added": added}

    @app.post("/api/intel")
    async def import_indicators(file: UploadFile, user: User = ANALYST) -> dict[str, int]:
        name, content = await _read(file)
        added = await run_in_threadpool(
            intel.import_text, store, content.decode("utf-8", "replace"), name)
        s.audit.record(user.name, "intel_imported", {"name": name, "added": added})
        return {"added": added}

    @app.post("/api/intel/feed")
    def feed(name: str, user: User = ADMIN) -> dict[str, int]:
        if name not in intel.FEEDS:
            raise HTTPException(404, "Unknown feed")
        added = _online(intel.update_feed, store, name)
        s.audit.record(user.name, "intel_feed", {"name": name, "added": added})
        return {"added": added}

    @app.get("/api/cve/programs")
    def programs() -> list[dict[str, str]]:
        return cve.installed_programs()

    @app.post("/api/cve/programs")
    def check_programs(user: User = ANALYST) -> dict[str, Any]:
        installed = cve.installed_programs()
        if not installed:
            raise HTTPException(409, "The installed program list is available on Windows only")
        found = _online(lambda: cve.match_programs(installed, cve.kev_entries()))
        s.audit.record(user.name, "cve_check", {"programs": len(installed), "matches": len(found)})
        return {"checked": len(installed), "findings": found}

    @app.post("/api/cve/packages")
    async def check_packages(file: UploadFile, user: User = ANALYST) -> dict[str, Any]:
        name, content = await _read(file)

        def work() -> tuple[int, list[dict[str, Any]]]:
            packages = cve.parse_inventory(name, content.decode("utf-8-sig", "replace"))
            return len(packages), cve.scan_packages(packages)

        checked, found = await run_in_threadpool(_online, work)
        s.audit.record(user.name, "cve_check", {"packages": checked, "matches": len(found)})
        return {"checked": checked, "findings": found}

    @app.get("/api/twin/this-pc")
    def this_pc() -> dict[str, Any]:
        return twin.this_pc()

    @app.post("/api/twin", dependencies=[ANALYST])
    def simulate(body: TwinModel) -> dict[str, Any]:
        try:
            return twin.simulate(body.model_dump(), body.entry)
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.post("/api/explain")
    def explain(body: Subject) -> dict[str, str]:
        subject = _subject(s, body)
        return {"text": assistant.explain(subject), "context": assistant.context_for(subject)}

    @app.get("/api/settings/ai")
    def ai_settings() -> dict[str, Any]:
        saved = _ai_settings(s)
        return {
            "provider": saved.get("provider", ""),
            "model": saved.get("model", ""),
            "base_url": saved.get("base_url", ""),
            "has_key": bool(saved.get("key")),
            "fallback_provider": saved.get("fallback_provider", ""),
            "fallback_model": saved.get("fallback_model", ""),
            "fallback_base_url": saved.get("fallback_base_url", ""),
            "has_fallback_key": bool(saved.get("fallback_key")),
        }

    @app.get("/api/settings/ai/ollama")
    def ollama_models() -> dict[str, Any]:
        try:
            return {"available": True, "models": assistant.list_ollama_models()}
        except NetworkError:
            return {"available": False, "models": []}

    @app.post("/api/settings/ai")
    def save_ai_settings(body: AiSettings, user: User = ADMIN) -> dict[str, bool]:
        existing = _ai_settings(s)
        if body.clear_key:
            key = ""
        elif body.key:
            key = _protect(body.key)
        else:
            # Preserve the previously saved key when only provider/model changes.
            key = existing.get("key", "")
        if body.clear_fallback_key:
            fb_key = ""
        elif body.fallback_key:
            fb_key = _protect(body.fallback_key)
        else:
            fb_key = existing.get("fallback_key", "")
        store.put("setting", {
            "id": "ai", "created": time.time(),
            "provider": body.provider, "model": body.model,
            "base_url": body.base_url.strip(), "key": key,
            "fallback_provider": body.fallback_provider,
            "fallback_model": body.fallback_model,
            "fallback_base_url": body.fallback_base_url.strip(),
            "fallback_key": fb_key,
        })
        s.audit.record(user.name, "ai_settings", {
            "provider": body.provider, "has_key": bool(key),
            "fallback_provider": body.fallback_provider, "has_fallback_key": bool(fb_key),
        })
        return {"ok": True}

    @app.post("/api/settings/ai/test")
    def test_ai(body: AiTestRequest, user: User = ADMIN) -> dict[str, Any]:
        saved = _ai_settings(s)
        if body.target == "fallback":
            fb = saved.get("fallback_provider", "")
            if not fb:
                raise HTTPException(409, "No fallback API provider configured")
            secret = _unprotect(saved["fallback_key"]) if saved.get("fallback_key") else ""
            return _online(assistant.test_connection, fb, secret,
                           saved.get("fallback_model", ""),
                           base_url=saved.get("fallback_base_url", ""))
        provider = saved.get("provider", "ollama")
        secret = _unprotect(saved["key"]) if provider != "ollama" and saved.get("key") else ""
        return _online(assistant.test_connection, provider, secret,
                       saved.get("model", ""), base_url=saved.get("base_url", ""))

    @app.post("/api/assistant")
    def ask(body: Subject, user: User = ANALYST) -> dict[str, Any]:
        saved = _ai_settings(s)
        provider = saved.get("provider", "ollama")
        fb = saved.get("fallback_provider", "")
        if provider not in ("ollama", "openai_compatible") and not saved.get("key"):
            raise HTTPException(409, "Add your AI provider key or select local Ollama first")
        context = assistant.context_for(_subject(s, body))
        secret = _unprotect(saved["key"]) if provider != "ollama" and saved.get("key") else ""
        fb_secret = _unprotect(saved["fallback_key"]) if fb and saved.get("fallback_key") else ""
        res = _online(
            assistant.ask_with_fallback, provider, secret,
            saved.get("model", ""), body.question, context,
            base_url=saved.get("base_url", ""),
            fallback_provider=fb, fallback_key=fb_secret,
            fallback_model=saved.get("fallback_model", ""),
            fallback_base_url=saved.get("fallback_base_url", ""),
        )
        s.audit.record(user.name, "ai_question", {
            "provider": res["used_provider"], "fallback_used": res["fallback_used"],
            "about": body.id,
        })
        return res


def _exports(app: FastAPI, s: Services) -> None:
    @app.get("/api/reports/{job_id}/{fmt}")
    def export(job_id: str, fmt: Literal["pdf", "stix", "sigma"],
               user: User = VIEWER) -> Response:
        found = _report(s, job_id)
        if found["type"] != "apk":
            raise HTTPException(422, "Exports are available for APK reports")
        stem = f"rakshak-{found['file']['sha256'][:12]}"
        s.audit.record(user.name, "exported", {"report": job_id, "format": fmt})
        if fmt == "pdf":
            return _download(reports.apk_pdf(found), f"{stem}.pdf", "application/pdf")
        if fmt == "stix":
            return _download(reports.apk_stix(found, time.time()), f"{stem}.stix.json",
                             "application/json")
        try:
            return _download(reports.apk_sigma(found), f"{stem}.yml", "application/yaml")
        except ValueError as error:
            raise HTTPException(422, str(error)) from error

    @app.post("/api/certin")
    def certin(body: CertIn, user: User = ANALYST) -> Response:
        alerts = [a.to_dict() for i in body.alert_ids if (a := s.store.alert(i))]
        if not alerts:
            raise HTTPException(404, "Choose at least one alert")
        details = {k: v[:600] for k, v in list(body.organisation.items())[:10]}
        s.audit.record(user.name, "certin_draft", {"alerts": len(alerts), "ref": new_id()[:8]})
        stamp = dt.datetime.now().strftime("%Y%m%d-%H%M")
        return _download(reports.certin_pdf(alerts, details), f"certin-draft-{stamp}.pdf",
                         "application/pdf")
