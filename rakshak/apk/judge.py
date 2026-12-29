"""Decide what the facts mean. Pure functions: same facts, same verdict.

Two separate scores are produced. `threat` measures behaviour typical of malware.
`weakness` measures security mistakes, which honest apps also make. Mixing them is
what makes scanners report ordinary apps as malicious.
"""

from __future__ import annotations

import re
from typing import Any
from urllib.parse import urlsplit

from .knowledge import BRANDS, DANGEROUS_PERMISSIONS

Facts = dict[str, Any]
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def _finding(rule: str, title: str, severity: str, points: int, why: str, advice: str,
             evidence: list[str] | None = None, technique: str = "") -> dict[str, Any]:
    return {"id": rule, "title": title, "severity": severity, "points": points, "why": why,
            "advice": advice, "evidence": (evidence or [])[:8], "technique": technique}


class _View:
    """Convenient questions about the facts."""

    def __init__(self, facts: Facts) -> None:
        self.facts = facts
        self.permissions = {p.removeprefix("android.permission.") for p in facts["permissions"]}

    def has(self, *names: str) -> bool:
        return any(name in self.permissions for name in names)

    def app(self, capability: str) -> bool:
        """True when the app's own code (not a bundled library) uses the capability."""
        return self.facts["hits"].get(capability, {}).get("app_count", 0) > 0

    def used(self, capability: str) -> bool:
        return capability in self.facts["hits"]

    def proof(self, *capabilities: str) -> list[str]:
        lines: list[str] = []
        for capability in capabilities:
            hit = self.facts["hits"].get(capability, {})
            lines += (hit.get("app") or hit.get("library") or [])[:3]
        return lines

    def guarded(self, permission: str, kind: str) -> list[str]:
        return [f"{c['type']} {c['name']} requires {permission}" for c in self.facts["components"]
                if c["type"] == kind and c["permission"].endswith(permission)]

    def receives(self, action: str) -> list[str]:
        return [f"receiver {c['name']} listens for {action}" for c in self.facts["components"]
                if c["type"] == "receiver" and any(a.endswith(action) for a in c["actions"])]


def threats(facts: Facts) -> list[dict[str, Any]]:
    """Behaviour findings. Each needs a combination of declared intent and real code."""
    v = _View(facts)
    out: list[dict[str, Any]] = []
    online = v.has("INTERNET") and v.used("network")
    sends = online or v.app("sms_send")
    accessibility = v.guarded("BIND_ACCESSIBILITY_SERVICE", "service")
    sms_receiver = v.receives("SMS_RECEIVED")

    if v.has("RECEIVE_SMS", "READ_SMS") and (v.app("sms_read") or sms_receiver) and sends:
        out.append(_finding(
            "sms_theft", "Reads text messages and can send them elsewhere", "high", 35,
            "This is how banking trojans steal one-time passwords.",
            "Do not install unless this is your SMS app. Change banking passwords if it ran.",
            sms_receiver + v.proof("sms_read", "network", "sms_send"), "T1636.004"))
    if v.has("SEND_SMS") and v.app("sms_send"):
        out.append(_finding(
            "sms_send", "Sends text messages from code", "medium", 15,
            "Can cause charges or spread itself to your contacts.",
            "Confirm the app has a clear reason to send messages.",
            v.proof("sms_send"), "T1582"))
    if accessibility and v.app("ui_control"):
        out.append(_finding(
            "accessibility", "Controls the screen through an accessibility service", "high", 30,
            "It can read what you see and press buttons for you.",
            "Never enable accessibility for an app you do not fully trust.",
            accessibility + v.proof("ui_control"), "T1516"))
    # A permission alone is not enough: the app must also be able to tell when to strike.
    watches = v.has("PACKAGE_USAGE_STATS") and v.app("foreground_watch")
    if v.has("SYSTEM_ALERT_WINDOW") and (accessibility or watches):
        out.append(_finding(
            "overlay", "Can put fake screens over other apps", "critical", 35,
            "Overlay plus knowing which app is open is the banking-trojan phishing pattern.",
            "Do not install. Remove it if present.",
            accessibility + v.proof("foreground_watch", "overlay"), "T1417.002"))
    elif v.has("SYSTEM_ALERT_WINDOW"):
        out.append(_finding(
            "overlay_permission", "Can draw over other apps", "low", 5,
            "Legitimate apps use this too.", "Grant only if the feature needs it.",
            technique="T1417.002"))
    admin = v.guarded("BIND_DEVICE_ADMIN", "receiver")
    if admin and v.app("admin_action"):
        out.append(_finding(
            "device_admin", "Can lock, wipe or change the device password", "high", 30,
            "Ransomware and stubborn malware use device administrator rights.",
            "Do not grant device administrator rights.",
            admin + v.proof("admin_action"), "T1629.002"))
    listener = v.guarded("BIND_NOTIFICATION_LISTENER_SERVICE", "service")
    if listener and online:
        out.append(_finding(
            "notifications", "Reads your notifications and has internet access", "medium", 20,
            "Notifications often carry one-time passwords and private messages.",
            "Allow notification access only for companion apps you trust.",
            listener + v.proof("network"), "T1517"))
    spying = [c for c in ("location", "audio", "camera", "contacts", "call_log", "sms_read",
                          "clipboard") if v.app(c)]
    if len(spying) >= 3 and online:
        out.append(_finding(
            "surveillance", "Collects several kinds of private data", "high", 25,
            f"Own code accesses {', '.join(spying)} and the app can reach the internet.",
            "Check that every one of these matches what the app is for.",
            v.proof(*spying), "T1430"))
    if v.app("screen_capture") and online:
        out.append(_finding(
            "screen_capture", "Can capture the screen and has internet access", "medium", 20,
            "Screen recording exposes passwords and messages.",
            "Expected only for screen-sharing or recording apps.",
            v.proof("screen_capture"), "T1513"))
    if v.app("dynamic_code"):
        hidden = facts["embedded"] + facts["high_entropy"]
        strong = bool(hidden) or v.has("REQUEST_INSTALL_PACKAGES")
        out.append(_finding(
            "dynamic_code", "Loads more code while running", "high" if strong else "medium",
            25 if strong else 10,
            "Code added after install cannot be reviewed by this or any static check."
            + (" The package also carries hidden payload files." if hidden else ""),
            "Treat the app as unverified; inspect the payload in an isolated device.",
            v.proof("dynamic_code") + hidden, "T1407"))
    if v.has("REQUEST_INSTALL_PACKAGES") and v.app("installer"):
        out.append(_finding(
            "installer", "Can ask to install other apps", "medium", 15,
            "Droppers use this to deliver the real malware.",
            "Refuse install prompts coming from this app.", v.proof("installer"), "T1407"))
    if v.app("hide_component") and v.receives("BOOT_COMPLETED"):
        out.append(_finding(
            "stealth", "Starts at boot and can switch off its own components", "medium", 15,
            "Used to hide the launcher icon while staying active.",
            "Check Settings > Apps if the icon disappears.",
            v.receives("BOOT_COMPLETED") + v.proof("hide_component"), "T1628.001"))
    if v.app("shell"):
        rooting = v.app("root_check")
        out.append(_finding(
            "shell", "Runs system commands", "medium" if rooting else "low", 10 if rooting else 5,
            "Used by rooting tools and by malware.", "Review why the app needs a shell.",
            v.proof("shell", "root_check"), "T1623"))
    if facts["bank_references"] and (accessibility or v.has("SYSTEM_ALERT_WINDOW")):
        out.append(_finding(
            "bank_targets", "Watches for specific banking apps", "critical", 30,
            "The code names banking apps and can act on top of other apps.",
            "Do not install. Warn your bank if it was used.",
            facts["bank_references"], "T1418"))
    label = set(re.findall(r"[a-z0-9]+", facts["app_name"].lower()))
    for brand, prefixes in BRANDS.items():
        if brand in label and not facts["package"].startswith(prefixes):
            out.append(_finding(
                "brand", f"Name mentions “{brand.upper()}” but the package is not that brand's",
                "medium", 20, f"Package is {facts['package']}. Fake banking apps copy names.",
                "Install banking apps only from the link on the bank's website.",
                [facts["app_name"]], "T1655"))
            break
    if facts["packers"]:
        out.append(_finding(
            "packed", "Code is hidden by a packer", "medium", 15,
            "Packing blocks static analysis. Some honest apps use it too.",
            "Treat the result as incomplete.", facts["packers"], "T1406.002"))
    for match in facts["yara"]:
        out.append(_finding(
            f"yara_{match['rule']}", match["title"], match["severity"], int(match["points"]),
            f"Signature rule {match['rule']} matched.", "Review the matched file.",
            [match["file"]], match.get("technique", "")))
    signers = facts["certificate"]["signers"]
    if any(s["debug"] for s in signers) and not facts["flags"]["debuggable"]:
        out.append(_finding(
            "debug_cert", "Released with a debug certificate", "low", 5,
            "Published apps are not normally signed with the public debug key.",
            "Do not trust it as an official release.", [s["subject"] for s in signers]))
    return out


def weaknesses(facts: Facts) -> list[dict[str, Any]]:
    """Security mistakes. They do not mean the app is malicious."""
    v = _View(facts)
    flags, cert = facts["flags"], facts["certificate"]
    out: list[dict[str, Any]] = []
    if flags["debuggable"]:
        out.append(_finding("debuggable", "App is debuggable", "high", 25,
                            "Anyone with USB access can read its private data.",
                            "Ship with android:debuggable=false."))
    if not cert["signed"]:
        out.append(_finding("unsigned", "No signature found", "high", 25,
                            "Android will not install it and its origin cannot be checked.",
                            "Obtain the app from its official source."))
    elif cert["schemes"] == ["v1"]:
        out.append(_finding("v1_only", "Only the old v1 signature", "medium", 10,
                            "v1 signing is open to modification attacks on old Android.",
                            "Sign with scheme v2 or later."))
    for signer in cert["signers"]:
        if signer["hash_algorithm"] in ("md5", "sha1"):
            out.append(_finding("weak_hash", "Certificate uses a weak hash", "low", 5,
                                f"Signed with {signer['hash_algorithm'].upper()}.",
                                "Use SHA-256 or stronger."))
        if signer["key_type"] == "rsa" and signer["key_bits"] < 2048:
            out.append(_finding("weak_key", "Signing key is too short", "medium", 10,
                                f"{signer['key_bits']}-bit RSA.", "Use at least 2048 bits."))
    if flags["cleartext"]:
        out.append(_finding("cleartext", "Allows unencrypted network traffic", "medium", 10,
                            "Data can be read or changed on public Wi-Fi.",
                            "Set usesCleartextTraffic=false."))
    if facts["code"]["empty_trust_checks"]:
        out.append(_finding("trust_all", "Accepts any TLS certificate", "critical", 30,
                            "Connections can be intercepted by anyone on the network.",
                            "Remove the custom TrustManager.",
                            facts["code"]["empty_trust_checks"]))
    exposed = [f"{c['type']} {c['name']}" for c in facts["components"]
               if c["exported"] and not c["permission"]
               and not any(a.endswith(("MAIN", "BOOT_COMPLETED")) for a in c["actions"])]
    if exposed:
        out.append(_finding("exported", f"{len(exposed)} component(s) open to other apps",
                            "medium", 10, "Other apps can start or query them.",
                            "Set exported=false or require a signature permission.", exposed))
    if flags["allow_backup"]:
        out.append(_finding("backup", "App data can be backed up", "low", 5,
                            "Backups may expose tokens and personal data.",
                            "Set allowBackup=false for sensitive apps."))
    if facts["min_sdk"] < 23:
        out.append(_finding("old_sdk", "Supports very old Android versions", "low", 5,
                            f"minSdk {facts['min_sdk']} lacks runtime permission prompts.",
                            "Raise minSdkVersion to 26 or later."))
    if facts["strings"]["secrets"]:
        out.append(_finding("secrets", "Secrets are built into the app", "high", 20,
                            "Anyone can extract them from the APK.",
                            "Revoke these keys and move them to a server.",
                            [f"{s['kind']} {s['value']} in {s['where']}"
                             for s in facts["strings"]["secrets"]]))
    for capability, title, advice in (
            ("weak_crypto", "Uses weak encryption modes", "Use AES-GCM."),
            ("js_bridge", "Exposes app code to web pages", "Load only trusted pages."),
            ("file_url_access", "WebView may read local files", "Disable file URL access.")):
        if v.app(capability):
            out.append(_finding(capability, title, "medium", 8,
                                "A common source of data leaks.", advice, v.proof(capability)))
    return out


def judge(facts: Facts, known_bad: dict[str, str] | None = None) -> dict[str, Any]:
    """Build the report. `known_bad` maps indicator values to the list that named them."""
    threat = threats(facts)
    weak = weaknesses(facts)
    indicators = [facts["file"]["sha256"], facts["file"]["md5"], facts["package"],
                  *(row["value"] for row in facts["strings"]["ips"])]
    indicators += [host for u in facts["strings"]["urls"]
                   if (host := (urlsplit(u["value"]).hostname or "").lower())]
    matched = {i: known_bad[i] for i in indicators if i in (known_bad or {})}
    if matched:
        threat.append(_finding("threat_intel", "Matches your threat intelligence list",
                               "critical", 100, "An indicator in this app is on a block list.",
                               "Do not install. Investigate any device that ran it.",
                               [f"{k} ({v})" for k, v in matched.items()]))
    score = min(100, sum(f["points"] for f in threat))
    verdict, level = next((v, lv) for limit, v, lv in (
        (70, "Likely malicious", "critical"), (40, "Suspicious", "high"),
        (15, "Needs review", "medium"), (0, "No strong malware indicators", "low"))
        if score >= limit)
    strong = sum(1 for f in threat if f["points"] >= 20 and f["evidence"])
    confidence = "high" if strong >= 2 or matched else "medium" if strong else "low"
    limitations = [
        "Static analysis only: the app was not run.",
        "The signature was read but not cryptographically verified.",
        "A low score is not proof that an app is safe.",
    ]
    if facts["packers"] or facts["high_entropy"] or facts["embedded"]:
        limitations.append("Packed, encrypted or embedded code was not analysed.")
    if facts["native"]:
        limitations.append("Native libraries were inspected for strings only.")
    limitations += facts["errors"]
    by_weight = lambda f: (SEVERITY_ORDER[f["severity"]], -f["points"])  # noqa: E731
    return {
        "verdict": verdict, "severity": level, "threat_score": score, "confidence": confidence,
        "weakness_score": min(100, sum(f["points"] for f in weak)),
        "threats": sorted(threat, key=by_weight), "weaknesses": sorted(weak, key=by_weight),
        "permissions": [{"name": p, "risk": DANGEROUS_PERMISSIONS.get(
            p.removeprefix("android.permission."), "")} for p in facts["permissions"]],
        "limitations": limitations,
        **{key: facts[key] for key in (
            "file", "package", "app_name", "version_name", "version_code", "min_sdk",
            "target_sdk", "main_activity", "components", "certificate", "code", "native",
            "embedded", "high_entropy", "packers", "strings", "yara")},
    }
