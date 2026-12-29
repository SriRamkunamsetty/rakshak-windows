"""Threat intelligence: indicators imported by the user or downloaded from a public feed."""

from __future__ import annotations

import ipaddress
import json
import re

from .net import fetch
from .storage import Store

MAX_INDICATORS = 200_000
FEEDS = {
    "Feodo Tracker (botnet servers)":
        "https://feodotracker.abuse.ch/downloads/ipblocklist_recommended.txt",
    "URLhaus (malware URLs & hosts)":
        "https://urlhaus.abuse.ch/downloads/text_recent/",
    "MalwareBazaar (recent SHA-256)":
        "https://bazaar.abuse.ch/export/txt/sha256/recent/",
}
_HASH = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
_DOMAIN = re.compile(r"^(?=.{4,253}$)(?:[a-z0-9_-]{1,63}\.)+[a-z]{2,24}$")
_STIX = re.compile(r"(?:ipv4-addr|ipv6-addr|domain-name):value\s*=\s*'([^']+)'"
                   r"|file:hashes\.'?[\w-]+'?\s*=\s*'([^']+)'")


_FILE_EXTENSIONS = {
    "txt", "md", "pdf", "doc", "docx", "xls", "xlsx", "csv", "json", "jsonl", "xml", "yml", "yaml",
    "png", "jpg", "jpeg", "gif", "svg", "webp", "bmp", "ico",
    "exe", "dll", "sys", "msi", "apk", "jar", "zip", "rar", "tar", "gz", "7z",
    "py", "pyc", "js", "ts", "css", "html", "htm", "java", "kt", "cs", "go", "rs", "ps1", "bat",
    "vbs", "sh", "log", "tmp", "bak", "ini", "cfg", "conf", "db", "sqlite", "so", "dex", "bin",
}


def clean(value: str) -> str | None:
    """Return a normalised indicator, or None when the text is not one."""
    value = value.strip().strip("\"'").lower().replace("[.]", ".")
    try:
        address = ipaddress.ip_address(value)
        return value if address.is_global else None
    except ValueError:
        if _HASH.match(value):
            return value
        if _DOMAIN.match(value):
            tld = value.rsplit(".", 1)[-1]
            if tld in _FILE_EXTENSIONS:
                return None
            return value
        return None


def parse(text: str) -> list[str]:
    """Accept a plain list, CSV, hosts file or STIX 2 bundle."""
    candidates: list[str] = []
    try:
        document = json.loads(text)
        for item in document.get("objects", []):
            candidates += [a or b for a, b in _STIX.findall(str(item.get("pattern", "")))]
    except (json.JSONDecodeError, AttributeError):
        for line in text.splitlines():
            if line.lstrip().startswith("#"):
                continue
            candidates += re.split(r"[,;\s]+", line)
    found = dict.fromkeys(filter(None, map(clean, candidates)))
    return list(found)[:MAX_INDICATORS]


def import_text(store: Store, text: str, source: str) -> int:
    values = parse(text)
    store.add_iocs(values, source[:100])
    return len(values)


def update_feed(store: Store, name: str) -> int:
    import time
    from urllib.parse import urlsplit

    raw = fetch(FEEDS[name]).decode("utf-8", "replace")
    # Extract hostnames from URL feeds cleanly in addition to plain IOCs.
    extra_lines: list[str] = []
    for line in raw.splitlines():
        s = line.strip()
        if s.startswith(("http://", "https://")):
            host = (urlsplit(s).hostname or "").lower()
            if host:
                extra_lines.append(host)
    values = parse(raw + "\n" + "\n".join(extra_lines))
    store.replace_iocs_for_source(values, name[:100])
    store.set_feed_status(name, last_ok=time.time(), count=len(values), last_error="")
    return len(values)


def fetch_misp(store: Store, server_url: str, api_key: str, *, limit: int = 500) -> int:
    """Pull recent IDS indicators from a user-configured MISP instance."""
    import time

    base = server_url.rstrip("/")
    body = json.loads(fetch(
        f"{base}/attributes/restSearch",
        {"returnFormat": "json", "to_ids": True, "limit": min(limit, 5000)},
        {"Authorization": api_key, "Accept": "application/json"},
    ))
    attrs = ((body.get("response") or {}).get("Attribute")) or []
    raw = "\n".join(str(a.get("value", "")) for a in attrs if isinstance(a, dict))
    values = parse(raw)
    store.replace_iocs_for_source(values, "MISP")
    store.set_feed_status("MISP", last_ok=time.time(), count=len(values), last_error="")
    return len(values)


def fetch_otx(store: Store, api_key: str, *, limit: int = 50) -> int:
    """Pull subscribed pulse indicators from AlienVault OTX."""
    import time

    body = json.loads(fetch(
        f"https://otx.alienvault.com/api/v1/pulses/subscribed?limit={min(limit, 100)}",
        headers={"X-OTX-API-KEY": api_key},
    ))
    raw_items: list[str] = []
    for pulse in body.get("results") or []:
        for ind in pulse.get("indicators") or []:
            raw_items.append(str(ind.get("indicator", "")))
    values = parse("\n".join(raw_items))
    store.replace_iocs_for_source(values, "AlienVault OTX")
    store.set_feed_status("AlienVault OTX", last_ok=time.time(), count=len(values), last_error="")
    return len(values)
