# Writes findings.csv, findings.json and report.html. The HTML is one file with
# inline CSS/JS so it can be emailed or dropped in an evidence folder as-is.
from __future__ import annotations

import csv
import json
from collections import Counter
from datetime import date
from html import escape
from pathlib import Path

from .rules import Finding

SEV_COLOR = {"critical": "#ff5c6c", "high": "#ff9f43", "medium": "#f7d154", "low": "#7aa2f7"}
FIELDS = ["rule", "severity", "control", "system", "account_id", "username", "owner", "detail", "remediation"]


def write_csv(findings: list[Finding], path: Path) -> None:
    with path.open("w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(x.to_dict() for x in findings)


def write_json(findings: list[Finding], summary: dict, path: Path) -> None:
    path.write_text(json.dumps({"summary": summary, "findings": [f.to_dict() for f in findings]}, indent=2))


def summarize(findings: list[Finding], n_accounts: int, n_people: int, score: int, as_of: date) -> dict:
    sev = Counter(f.severity for f in findings)
    return {
        "as_of": as_of.isoformat(),
        "accounts_reviewed": n_accounts,
        "people_in_roster": n_people,
        "findings": len(findings),
        "by_severity": {k: sev.get(k, 0) for k in SEV_COLOR},
        "by_rule": dict(Counter(f.rule for f in findings).most_common()),
        "risk_score": score,
    }


def write_html(findings: list[Finding], s: dict, path: Path) -> None:
    sev = s["by_severity"]
    total = max(1, s["findings"])
    bar = "".join(
        f'<div style="width:{sev[k] / total * 100:.2f}%;background:{c}" title="{k}: {sev[k]}"></div>'
        for k, c in SEV_COLOR.items() if sev[k]
    )
    tiles = "".join(
        f'<div class="tile"><div class="n" style="color:{SEV_COLOR[k]}">{sev[k]}</div><div class="l">{k}</div></div>'
        for k in SEV_COLOR
    )
    max_rule = max(s["by_rule"].values(), default=1)
    rules = "".join(
        f'<div class="rrow"><span class="rname">{escape(r)}</span>'
        f'<span class="rbar"><span style="width:{n / max_rule * 100:.1f}%"></span></span><span class="rn">{n}</span></div>'
        for r, n in s["by_rule"].items()
    )
    rows = "".join(
        "<tr data-sev='{0}'>".format(f.severity)
        + f'<td><span class="pill" style="background:{SEV_COLOR[f.severity]}">{f.severity}</span></td>'
        + "".join(f"<td>{escape(str(getattr(f, k)))}</td>" for k in FIELDS[0:1] + FIELDS[2:])
        + "</tr>"
        for f in findings
    )
    score = s["risk_score"]
    score_color = "#ff5c6c" if score >= 60 else "#ff9f43" if score >= 30 else "#9ece6a"
    html = f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Access Review Report — {s['as_of']}</title>
<style>
:root{{--bg:#0f1117;--panel:#171a23;--line:#262a36;--text:#d7dae0;--muted:#8b90a0;--accent:#7aa2f7}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--text);font:14px/1.5 system-ui,-apple-system,Segoe UI,sans-serif}}
main{{max-width:1200px;margin:0 auto;padding:32px 24px}}
h1{{font-size:22px;margin:0 0 4px}}h2{{font-size:15px;margin:28px 0 12px;color:var(--muted);text-transform:uppercase;letter-spacing:.06em}}
.sub{{color:var(--muted)}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px;margin-top:20px}}
.tile{{background:var(--panel);border:1px solid var(--line);border-radius:10px;padding:14px 16px}}
.n{{font-size:28px;font-weight:650}}.l{{color:var(--muted);text-transform:capitalize}}
.bar{{display:flex;height:10px;border-radius:5px;overflow:hidden;background:var(--line);margin-top:16px}}
.rrow{{display:grid;grid-template-columns:230px 1fr 40px;gap:12px;align-items:center;margin:6px 0}}
.rname{{font-family:ui-monospace,monospace;font-size:12.5px}}.rn{{text-align:right;color:var(--muted)}}
.rbar{{background:var(--line);height:8px;border-radius:4px;overflow:hidden}}.rbar span{{display:block;height:100%;background:var(--accent)}}
.filters button{{background:var(--panel);color:var(--text);border:1px solid var(--line);border-radius:6px;padding:5px 12px;margin-right:6px;cursor:pointer}}
.filters button.on{{border-color:var(--accent);color:var(--accent)}}
table{{width:100%;border-collapse:collapse;margin-top:12px;font-size:13px}}
th,td{{text-align:left;padding:8px 10px;border-bottom:1px solid var(--line);vertical-align:top}}
th{{color:var(--muted);font-weight:500;position:sticky;top:0;background:var(--bg)}}
td:nth-child(2),td:nth-child(3){{font-family:ui-monospace,monospace;font-size:12px;white-space:nowrap}}
.pill{{color:#111;border-radius:4px;padding:1px 7px;font-size:11.5px;font-weight:600;text-transform:uppercase}}
footer{{margin-top:32px;color:var(--muted);font-size:12px}}
</style></head><body><main>
<h1>Access Review Report</h1>
<div class="sub">As of {s['as_of']} · {s['accounts_reviewed']} accounts · {s['people_in_roster']} people in HR roster</div>
<div class="grid">
<div class="tile"><div class="n" style="color:{score_color}">{score}</div><div class="l">Risk score / 100</div></div>
<div class="tile"><div class="n">{s['findings']}</div><div class="l">Findings</div></div>
{tiles}</div>
<div class="bar">{bar}</div>
<h2>Findings by rule</h2>{rules}
<h2>Findings</h2>
<div class="filters">
<button class="on" data-f="all">All</button>{''.join(f'<button data-f="{k}">{k.title()}</button>' for k in SEV_COLOR)}
</div>
<table><thead><tr><th>Severity</th><th>Rule</th><th>NIST 800-53</th><th>System</th><th>Account</th><th>Username</th><th>Owner</th><th>Detail</th><th>Remediation</th></tr></thead>
<tbody>{rows}</tbody></table>
<footer>Generated by access-review-auditor · Control references: NIST SP 800-53 Rev. 5</footer>
</main>
<script>
document.querySelectorAll('.filters button').forEach(b=>b.onclick=()=>{{
 document.querySelectorAll('.filters button').forEach(x=>x.classList.toggle('on',x===b));
 const f=b.dataset.f;document.querySelectorAll('tbody tr').forEach(r=>r.style.display=(f==='all'||r.dataset.sev===f)?'':'none');
}});
</script></body></html>"""
    path.write_text(html, encoding="utf-8")
