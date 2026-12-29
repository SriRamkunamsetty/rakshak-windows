"""Vulnerability check: OSV + EPSS + CISA KEV with caching and package-lock v1/v2/v3."""

from __future__ import annotations

import json
import re
import sys
from concurrent.futures import ThreadPoolExecutor
from typing import Any

from .net import NetworkError, fetch

OSV_BATCH = "https://api.osv.dev/v1/querybatch"
OSV_VULN = "https://api.osv.dev/v1/vulns/"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss?cve="
MAX_PACKAGES = 500
MAX_DETAILS = 100
_PURL = {"pypi": "PyPI", "npm": "npm", "maven": "Maven", "golang": "Go", "nuget": "NuGet",
         "cargo": "crates.io", "gem": "RubyGems", "composer": "Packagist"}
_SEVERITY_ORDER = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3}


def _walk_npm_v1(deps: dict[str, Any], out: list[dict[str, str]]) -> None:
    for name, info in deps.items():
        if isinstance(info, dict):
            ver = info.get("version")
            if isinstance(ver, str) and ver and not ver.startswith(("file:", "git+", "http")):
                out.append({"ecosystem": "npm", "name": name, "version": ver})
            if isinstance(info.get("dependencies"), dict):
                _walk_npm_v1(info["dependencies"], out)


def parse_inventory(name: str, text: str) -> list[dict[str, str]]:
    """Read requirements.txt, package-lock.json (v1/v2/v3) or a CycloneDX SBOM."""
    packages: list[dict[str, str]] = []
    if name.lower().endswith(".json"):
        try:
            doc = json.loads(text)
            if doc.get("bomFormat") == "CycloneDX":
                for part in doc.get("components", []):
                    match = re.match(r"pkg:([\w-]+)/(.+?)@([^?#]+)", part.get("purl", ""))
                    if match and match[1] in _PURL:
                        package = match[2].replace("%40", "@")
                        if match[1] == "maven":
                            package = package.replace("/", ":")
                        packages.append({"ecosystem": _PURL[match[1]], "name": package,
                                         "version": match[3]})
            elif doc.get("packages"):
                for path, info in (doc.get("packages") or {}).items():
                    if path and info.get("version"):
                        packages.append({"ecosystem": "npm", "version": info["version"],
                                         "name": path.split("node_modules/")[-1]})
            elif isinstance(doc.get("dependencies"), dict):
                _walk_npm_v1(doc["dependencies"], packages)
        except (json.JSONDecodeError, AttributeError, TypeError) as error:
            raise ValueError("The JSON file is not a recognised inventory") from error
    else:
        for line in text.splitlines():
            if match := re.match(r"\s*([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;#]+)", line):
                packages.append({"ecosystem": "PyPI", "name": match[1], "version": match[2]})
    if not packages:
        raise ValueError("No packages with exact versions were found")
    return packages[:MAX_PACKAGES]


def kev_entries() -> list[dict[str, Any]]:
    return json.loads(fetch(KEV_URL)).get("vulnerabilities", [])


def epss_scores(cve_ids: list[str]) -> dict[str, float]:
    """Fetch EPSS exploitation probabilities (best effort; offline/errors return empty dict)."""
    unique = [c for c in dict.fromkeys(cve_ids) if c.startswith("CVE-")][:100]
    if not unique:
        return {}
    try:
        data = json.loads(fetch(EPSS_URL + ",".join(unique), timeout=10))
        return {row["cve"]: float(row["epss"]) for row in data.get("data") or []
                if row.get("cve") and row.get("epss") is not None}
    except (NetworkError, ValueError, KeyError, TypeError):
        return {}


def scan_packages(packages: list[dict[str, str]],
                  *, with_epss: bool = False) -> list[dict[str, Any]]:
    """Version-accurate matches from OSV, with actively exploited ones first."""
    queries = [{"package": {"name": p["name"], "ecosystem": p["ecosystem"]},
                "version": p["version"]} for p in packages]
    results = json.loads(fetch(OSV_BATCH, {"queries": queries})).get("results", [])
    exploited = {entry["cveID"] for entry in kev_entries()}
    unique_ids: list[str] = []
    for result in results:
        for vuln in result.get("vulns", []):
            key = vuln["id"]
            if key not in unique_ids and len(unique_ids) < MAX_DETAILS:
                unique_ids.append(key)

    def load_detail(vid: str) -> tuple[str, dict[str, Any]]:
        return vid, json.loads(fetch(OSV_VULN + vid))

    details: dict[str, dict[str, Any]] = {}
    if unique_ids:
        with ThreadPoolExecutor(max_workers=min(6, len(unique_ids))) as pool:
            for vid, body in pool.map(load_detail, unique_ids):
                details[vid] = body

    found: list[dict[str, Any]] = []
    all_cves: list[str] = []
    for package, result in zip(packages, results, strict=False):
        for vuln in result.get("vulns", []):
            key = vuln["id"]
            detail = details.get(key, {})
            ids = [key, *detail.get("aliases", [])]
            cves = [i for i in ids if i.startswith("CVE-")]
            all_cves += cves
            found.append({
                "package": f"{package['name']} {package['version']}", "id": key,
                "cves": cves,
                "summary": str(detail.get("summary") or "See the advisory")[:300],
                "severity": str((detail.get("database_specific") or {}).get("severity")
                                or "UNKNOWN").upper(),
                "exploited": any(i in exploited for i in ids), "match": "exact version",
                "epss": None,
            })
    if with_epss and all_cves:
        scores = epss_scores(all_cves)
        for item in found:
            best = max((scores[c] for c in item["cves"] if c in scores), default=None)
            item["epss"] = round(best, 4) if best is not None else None
    found.sort(key=lambda f: (not f["exploited"], _SEVERITY_ORDER.get(f["severity"], 4),
                              -(f["epss"] or 0.0)))
    return found


def installed_programs() -> list[dict[str, str]]:
    """Names and versions from the Windows uninstall registry keys."""
    if sys.platform != "win32":
        return []
    import winreg

    found: dict[str, str] = {}
    base = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall"
    for hive, view in ((winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_64KEY),
                       (winreg.HKEY_LOCAL_MACHINE, winreg.KEY_WOW64_32KEY),
                       (winreg.HKEY_CURRENT_USER, 0)):
        try:
            root = winreg.OpenKey(hive, base, 0, winreg.KEY_READ | view)
        except OSError:
            continue
        with root:
            for index in range(winreg.QueryInfoKey(root)[0]):
                try:
                    with winreg.OpenKey(root, winreg.EnumKey(root, index)) as key:
                        name = str(winreg.QueryValueEx(key, "DisplayName")[0])
                        try:
                            found[name] = str(winreg.QueryValueEx(key, "DisplayVersion")[0])
                        except OSError:
                            found[name] = ""
                except OSError:
                    continue
    return [{"name": n, "version": v} for n, v in sorted(found.items())]


def match_programs(programs: list[dict[str, str]],
                   entries: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Name-only matches: they say which programs to update-check, not that one is vulnerable."""
    found = []
    for program in programs:
        text = f" {program['name'].lower()} "
        for entry in entries:
            product = str(entry.get("product", "")).lower()
            vendor = str(entry.get("vendorProject", "")).lower()
            if len(product) < 4 or f" {product} " not in text:
                continue
            # Generic product words must be accompanied by the vendor name.
            if " " not in product and vendor not in text and product not in (
                    "chrome", "firefox", "winrar", "7-zip", "acrobat"):
                continue
            found.append({
                "package": f"{program['name']} {program['version']}".strip(), "id": entry["cveID"],
                "cves": [entry["cveID"]], "summary": entry.get("vulnerabilityName", ""),
                "severity": "CHECK", "exploited": True,
                "match": "product name only: check your version",
                "action": entry.get("requiredAction", ""),
            })
    found.sort(key=lambda f: f["id"], reverse=True)
    return found[:200]
