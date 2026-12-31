"""Export findings as PDF, STIX 2.1 and a draft CERT-In incident report."""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
import uuid
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from xml.sax.saxutils import escape  # nosec B406

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import Flowable, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

_STYLES = getSampleStyleSheet()
_NAMESPACE = uuid.UUID("6f1c9a0e-3a57-4a0b-9a34-7d0f5b9d2c11")


def _register_unicode_font() -> str | None:
    """Use an installed Unicode TTF font (e.g., Nirmala/Segoe/DejaVu) so non-Latin text renders."""
    candidates = [
        Path(r"C:\Windows\Fonts\Nirmala.ttf"),
        Path(r"C:\Windows\Fonts\segoeui.ttf"),
        Path(r"C:\Windows\Fonts\DejaVuSans.ttf"),
        Path("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"),
    ]
    for path in candidates:
        if path.is_file():
            try:
                pdfmetrics.registerFont(TTFont("RakshakUnicode", str(path)))
                return "RakshakUnicode"
            except Exception:
                import logging

                logging.getLogger(__name__).debug("Skipped font %s", path)
    return None


_FONT = _register_unicode_font()
if _FONT:
    for _style in _STYLES.byName.values():
        _style.fontName = _FONT


def _text(value: object, style: str = "BodyText") -> Paragraph:
    """All report text passes through here, so file content can never become markup."""
    raw = str(value)
    clean = raw if _FONT else raw.encode("latin-1", "replace").decode("latin-1")
    clean = "".join(c if c >= " " or c == "\n" else " " for c in clean)
    return Paragraph(escape(clean).replace("\n", "<br/>"), _STYLES[style])


def _table(rows: list[tuple[str, object]]) -> Table:
    table = Table([[_text(k), _text(v)] for k, v in rows], colWidths=[130, 380])
    table.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.4, colors.lightgrey),
                               ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    return table


def _render(title: str, story: list[Flowable]) -> bytes:
    buffer = io.BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, title=title, leftMargin=42, rightMargin=42).build(
        [_text(title, "Title"), *story])
    return buffer.getvalue()


def apk_pdf(report: dict[str, Any]) -> bytes:
    cert = report["certificate"]
    story: list[Flowable] = [_table([
        ("Verdict", f"{report['verdict']} ({report['confidence']} confidence)"),
        ("Threat score", f"{report['threat_score']}/100"),
        ("Weakness score", f"{report['weakness_score']}/100"),
        ("App", f"{report['app_name']}  {report['version_name']}"),
        ("Package", report["package"]),
        ("SHA-256", report["file"]["sha256"]),
        ("Size", f"{report['file']['size']:,} bytes"),
        ("SDK", f"min {report['min_sdk']}, target {report['target_sdk']}"),
        ("Signature", ", ".join(cert["schemes"]) or "none"),
        *[("Signer", f"{s['subject']}\nSHA-256 {s['sha256']}") for s in cert["signers"]],
    ])]
    for heading, key in (("Malware behaviour", "threats"), ("Security weaknesses", "weaknesses")):
        story.append(_text(heading, "Heading2"))
        if not report[key]:
            story.append(_text("None found."))
        for finding in report[key]:
            story += [_text(f"[{finding['severity'].upper()}] {finding['title']}", "Heading3"),
                      _text(finding["why"]), _text(f"Advice: {finding['advice']}")]
            story += [_text(f"Evidence: {line}")
                      for line in finding["evidence"]]
    indicators = [f"{u['value']}  (in {u['where']})" for u in report["strings"]["urls"][:40]]
    indicators += [f"{i['value']}  (in {i['where']})" for i in report["strings"]["ips"][:40]]
    story += [_text("Network indicators", "Heading2"),
              *[_text(i) for i in indicators or ["None found."]],
              _text("Permissions", "Heading2"),
              *[_text(f"{p['name']}  {p['risk']}") for p in report["permissions"]],
              _text("Limits of this analysis", "Heading2"),
              *[_text(line) for line in report["limitations"]]]
    return _render("RAKSHAK APK analysis", story)


def _stix_time(timestamp: float) -> str:
    return dt.datetime.fromtimestamp(timestamp, dt.UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def apk_stix(report: dict[str, Any], created: float) -> str:
    """Indicators for the analysed file and, only for risky apps, its network addresses."""
    stamp = _stix_time(created)

    def obj(kind: str, seed: str, **fields: Any) -> dict[str, Any]:
        return {"type": kind, "spec_version": "2.1",
                "id": f"{kind}--{uuid.uuid5(_NAMESPACE, kind + seed)}",
                "created": stamp, "modified": stamp, **fields}

    sha = report["file"]["sha256"]
    patterns = [(f"[file:hashes.'SHA-256' = '{sha}']", f"APK {report['package']}")]
    if report["threat_score"] >= 40:
        quote = lambda v: v.replace("\\", "\\\\").replace("'", "\\'")  # noqa: E731
        patterns += [(f"[url:value = '{quote(u['value'])}']", "URL found in the app")
                     for u in report["strings"]["urls"][:30]]
        patterns += [(f"[ipv4-addr:value = '{i['value']}']", "Address found in the app")
                     for i in report["strings"]["ips"][:30]]
    identity = obj("identity", "rakshak", name="RAKSHAK", identity_class="system")
    indicators = [obj("indicator", p, name=n, pattern=p, pattern_type="stix", valid_from=stamp,
                      created_by_ref=identity["id"],
                      indicator_types=["malicious-activity" if report["threat_score"] >= 70
                                       else "anomalous-activity"])
                  for p, n in patterns]
    objects = [identity, *indicators]
    summary = obj("report", sha, name=f"Analysis of {report['package']}: {report['verdict']}",
                  published=stamp, report_types=["malware" if report["threat_score"] >= 40
                                                 else "threat-report"],
                  object_refs=[o["id"] for o in indicators], created_by_ref=identity["id"])
    return json.dumps({"type": "bundle", "id": f"bundle--{uuid.uuid5(_NAMESPACE, sha)}",
                       "objects": [*objects, summary]}, indent=2)


def apk_sigma(report: dict[str, Any]) -> str:
    """Sigma rule for the network indicators (IPs and domains) in a risky app."""
    ips = [i["value"] for i in report["strings"]["ips"][:50]]
    domains = sorted({
        host for u in report["strings"]["urls"][:50]
        if (host := (urlsplit(u["value"]).hostname or "").lower()) and host not in ips
    })
    if report["threat_score"] < 40 or (not ips and not domains):
        raise ValueError("No network indicators from a risky app to build a rule from")
    package = "".join(c for c in report["package"] if c.isalnum() or c in "._")[:100]
    blocks: list[str] = []
    conds: list[str] = []
    if ips:
        lines = "\n".join(f"      - '{ip}'" for ip in ips)
        blocks.append(f"  sel_ip:\n    DestinationIp:\n{lines}")
        conds.append("sel_ip")
    if domains:
        lines = "\n".join(f"      - '{d}'" for d in domains)
        blocks.append(f"  sel_domain:\n    QueryName|endswith:\n{lines}")
        conds.append("sel_domain")
    detection = "\n".join(blocks)
    return (f"title: Network indicator found in {package}\n"
            f"id: {uuid.uuid5(_NAMESPACE, report['file']['sha256'])}\nstatus: experimental\n"
            f"level: high\nlogsource:\n  category: network_connection\n"
            f"detection:\n{detection}\n  condition: {' or '.join(conds)}\n")


def certin_pdf(alerts: list[dict[str, Any]], organisation: dict[str, str]) -> bytes:
    """A draft to review and submit yourself. Nothing is sent anywhere."""
    when = lambda ts: dt.datetime.fromtimestamp(ts).astimezone().strftime("%d %b %Y %H:%M:%S %Z")  # noqa: E731
    first = min(a["first_seen"] for a in alerts)
    statuses = {a["status"] for a in alerts}
    if "open" in statuses:
        status_label = "Open"
    elif "resolved" in statuses:
        status_label = "Resolved"
    else:
        status_label = "Closed (False positive)"
    story: list[Flowable] = [
        _text("DRAFT. Check every field before sending to incident@cert-in.org.in. CERT-In's "
              "April 2022 directions ask for reporting within 6 hours of noticing an incident."),
        Spacer(1, 8),
        _table([(label, organisation.get(key) or "[fill in]") for label, key in (
            ("Organisation", "organisation"), ("Contact person", "contact"), ("Email", "email"),
            ("Phone", "phone"), ("Affected system / location", "system"))]),
        _table([("First observed", when(first)), ("Draft prepared", when(dt.datetime.now().timestamp())),
                ("Incident type", ", ".join(sorted({a["title"] for a in alerts}))[:600]),
                ("Current status", status_label),
                ("Impact", organisation.get("impact") or "[describe]"),
                ("Actions taken", organisation.get("actions") or "[describe]")]),
        _text("Observations", "Heading2"),
    ]
    for alert in alerts:
        story += [_text(f"{when(alert['first_seen'])} - {alert['title']} ({alert['severity']})", "Heading3"),
                  _text(f"{alert['why']}\nAffected: {alert['entity']}. Technique: {alert['technique']}. "
                        f"Source: {alert['source']}."),
                  *[_text(f"Evidence: {e}") for e in alert["evidence"][:5]]]
    return _render("CERT-In incident report (draft)", story)


def audit_export_json(entries: list[dict[str, Any]], intact: bool, checked: int) -> str:
    """Export the HMAC audit chain with its head MAC anchor for external tamper checks."""
    head = entries[0]["mac"] if entries else "0" * 64
    return json.dumps({
        "exported_at": _stix_time(dt.datetime.now(dt.UTC).timestamp()),
        "intact": intact,
        "checked": checked,
        "head_mac": head,
        "entries": list(reversed(entries)),
    }, indent=2)


def audit_export_csv(entries: list[dict[str, Any]], intact: bool, checked: int) -> str:
    """Export the HMAC audit chain as CSV with a comment header carrying the head MAC anchor."""
    head = entries[0]["mac"] if entries else "0" * 64
    buf = io.StringIO()
    buf.write(f"# intact={intact} checked={checked} head_mac={head}\n")
    writer = csv.writer(buf, lineterminator="\n")
    writer.writerow(["seq", "ts", "actor", "event", "detail", "mac"])
    for row in reversed(entries):
        detail = row.get("detail", {})
        writer.writerow([
            row.get("seq", ""),
            row.get("ts", ""),
            row.get("actor", ""),
            row.get("event", ""),
            json.dumps(detail, sort_keys=True) if isinstance(detail, (dict, list)) else str(detail),
            row.get("mac", ""),
        ])
    return buf.getvalue()
