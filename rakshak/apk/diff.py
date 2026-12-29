"""Compare two static APK scan reports to spot newly added risk between versions."""

from __future__ import annotations

from typing import Any


def diff_reports(old: dict[str, Any], new: dict[str, Any]) -> dict[str, Any]:
    """Return structured additions, removals and score deltas between two APK reports."""
    old_perms = {p["name"] for p in old.get("permissions", [])}
    new_perms = {p["name"] for p in new.get("permissions", [])}
    old_threats = {t["id"] for t in old.get("threats", [])}
    new_threats = {t["id"] for t in new.get("threats", [])}
    old_urls = {u["value"] for u in old.get("strings", {}).get("urls", [])}
    new_urls = {u["value"] for u in new.get("strings", {}).get("urls", [])}
    old_ips = {i["value"] for i in old.get("strings", {}).get("ips", [])}
    new_ips = {i["value"] for i in new.get("strings", {}).get("ips", [])}
    old_certs = {s["sha256"] for s in old.get("certificate", {}).get("signers", [])}
    new_certs = {s["sha256"] for s in new.get("certificate", {}).get("signers", [])}
    return {
        "old_version": old.get("version_name", ""),
        "new_version": new.get("version_name", ""),
        "threat_delta": int(new.get("threat_score", 0)) - int(old.get("threat_score", 0)),
        "weakness_delta": int(new.get("weakness_score", 0)) - int(old.get("weakness_score", 0)),
        "signer_changed": old_certs != new_certs,
        "added_permissions": sorted(new_perms - old_perms),
        "removed_permissions": sorted(old_perms - new_perms),
        "added_threats": sorted(new_threats - old_threats),
        "removed_threats": sorted(old_threats - new_threats),
        "added_urls": sorted(new_urls - old_urls)[:50],
        "added_ips": sorted(new_ips - old_ips)[:50],
    }
