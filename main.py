import argparse
import json
from pathlib import Path

from scanner.checks import ALL_CHECKS
from scanner.report import score, to_html

ORDER = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}


def scan(inventory):
    found = [f for check in ALL_CHECKS for f in check(inventory)]
    return sorted(found, key=lambda f: ORDER[f["severity"]])


def main():
    p = argparse.ArgumentParser(description="Cloud Security Posture Scanner")
    p.add_argument("--live", action="store_true", help="scan your AWS account (read-only)")
    p.add_argument("--input", default="sample_data/inventory.json")
    args = p.parse_args()
    if args.live:
        from scanner.aws import collect
        inventory = collect()
    else:
        inventory = json.loads(Path(args.input).read_text())
    findings = scan(inventory)
    for f in findings:
        print(f"[{f['severity']}] {f['rule']} {f['resource']}: {f['issue']}")
    print(f"\n{len(findings)} findings, score {score(findings)}/100")
    Path("report.html").write_text(to_html(findings), encoding="utf-8")


if __name__ == "__main__":
    main()
