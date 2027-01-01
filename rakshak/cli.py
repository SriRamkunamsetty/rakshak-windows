"""Operator and auditor command-line interface for RAKSHAK."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import integrity
from .apk.runner import analyse_isolated
from .audit import AuditLog, load_key
from .config import Paths, default_data_dir
from .storage import Store


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="rakshak-cli")
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("status", help="Show local database summary")
    sub.add_parser("verify-audit", help="Verify HMAC audit ledger integrity")
    exp = sub.add_parser("export-audit", help="Export audit ledger with head MAC anchor")
    exp.add_argument("output", type=Path)
    scan = sub.add_parser("scan", help="Analyse an APK file statically")
    scan.add_argument("apk", type=Path)
    chk = sub.add_parser("manifest", help="Print SHA-256 integrity manifest for package files")
    chk.add_argument("root", type=Path, nargs="?", default=Path(__file__).parent)
    vm = sub.add_parser("verify-manifest", help="Verify files against a saved SHA-256 manifest JSON")
    vm.add_argument("manifest", type=Path)
    vm.add_argument("root", type=Path, nargs="?", default=Path(__file__).parent)
    st = sub.add_parser("selftest", help="Run a static self-test on a sample APK")
    st.add_argument("apk", type=Path)

    args = parser.parse_args(argv)
    paths = Paths(default_data_dir()).create()

    if args.command == "manifest":
        print(json.dumps(integrity.build_manifest(args.root), indent=2))
        return 0
    if args.command == "verify-manifest":
        expected = json.loads(args.manifest.read_text(encoding="utf-8-sig"))
        result = integrity.verify_manifest(args.root, expected)
        print(json.dumps(result, indent=2))
        return 0 if result["ok"] else 2
    if args.command == "selftest":
        report = analyse_isolated(args.apk, {}, timeout=180)
        ok = report["threat_score"] >= 70
        print(json.dumps({"ok": ok, "verdict": report["verdict"],
                          "threat_score": report["threat_score"]}, indent=2))
        return 0 if ok else 1
    if args.command == "scan":
        report = analyse_isolated(args.apk, {})
        print(json.dumps({
            "verdict": report["verdict"],
            "threat_score": report["threat_score"],
            "weakness_score": report["weakness_score"],
            "threats": [t["title"] for t in report["threats"]],
        }, indent=2))
        return 0

    store = Store(paths.database)
    try:
        if args.command == "status":
            alerts = store.alerts(1000)
            print(json.dumps({
                "open_alerts": sum(1 for a in alerts if a.status == "open"),
                "total_alerts": len(alerts),
                "iocs": len(store.iocs()),
                "data_dir": str(paths.root),
            }, indent=2))
            return 0
        audit = AuditLog(store, load_key(paths.audit_key))
        if args.command == "verify-audit":
            intact, checked = audit.verify()
            print(f"{'INTACT' if intact else 'TAMPERED'} ({checked} entries checked)")
            return 0 if intact else 2
        if args.command == "export-audit":
            entries = audit.entries(limit=100_000)
            intact, checked = audit.verify()
            payload = {
                "intact": intact,
                "checked": checked,
                "head_mac": entries[0]["mac"] if entries else "0" * 64,
                "entries": list(reversed(entries)),
            }
            args.output.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            print(f"Exported {len(entries)} entries to {args.output}")
            return 0
    finally:
        store.close()
    return 1


if __name__ == "__main__":
    sys.exit(main())
