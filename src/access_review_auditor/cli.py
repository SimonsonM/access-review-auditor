"""Command-line entry point."""
from __future__ import annotations

import argparse
import sys
from datetime import date
from pathlib import Path

from . import __version__
from .models import load
from .report import summarize, write_csv, write_html, write_json
from .rules import SEVERITY_ORDER, risk_score, run


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="access-review-auditor",
        description="Audit user access against an HR roster: orphaned and dormant accounts, "
        "terminated-user access, missing MFA, shared accounts, excess privilege, and SoD conflicts.",
    )
    p.add_argument("--roster", type=Path, required=True, help="HR roster CSV")
    p.add_argument("--accounts", type=Path, required=True, help="Accounts CSV")
    p.add_argument("--entitlements", type=Path, required=True, help="Entitlements CSV")
    p.add_argument("--policy", type=Path, help="Policy TOML (dormancy, SoD rules, privileged departments)")
    p.add_argument("--as-of", type=date.fromisoformat, default=date.today(), help="Review date (YYYY-MM-DD)")
    p.add_argument("--out", type=Path, default=Path("out"), help="Output directory")
    p.add_argument("--fail-on", choices=list(SEVERITY_ORDER), help="Exit 1 if any finding at or above this severity (for CI)")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = p.parse_args(argv)

    ds = load(a.roster, a.accounts, a.entitlements, a.policy)
    findings = run(ds, a.as_of)
    s = summarize(findings, len(ds.accounts), len(ds.people), risk_score(findings, len(ds.accounts)), a.as_of)

    a.out.mkdir(parents=True, exist_ok=True)
    write_csv(findings, a.out / "findings.csv")
    write_json(findings, s, a.out / "findings.json")
    write_html(findings, s, a.out / "report.html")

    sev = s["by_severity"]
    print(f"Reviewed {s['accounts_reviewed']} accounts · {s['findings']} findings "
          f"(critical {sev['critical']}, high {sev['high']}, medium {sev['medium']}, low {sev['low']}) "
          f"· risk score {s['risk_score']}/100")
    print(f"Report: {a.out / 'report.html'}")

    if a.fail_on:
        cutoff = SEVERITY_ORDER[a.fail_on]
        if any(SEVERITY_ORDER[f.severity] <= cutoff for f in findings):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
