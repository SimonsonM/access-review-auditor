"""Generate a synthetic, deterministic sample dataset for a fictional company.

All names and records are invented. Seeded issues are injected at known rates so
the auditor's output can be checked against them.

    python scripts/make_sample_data.py sample_data
"""
from __future__ import annotations

import csv
import random
import sys
from datetime import date, timedelta
from pathlib import Path

AS_OF = date(2026, 12, 1)
rng = random.Random(42)

FIRST = ["Avery", "Jordan", "Riley", "Casey", "Morgan", "Quinn", "Taylor", "Reese", "Dakota", "Skyler",
         "Rowan", "Emerson", "Finley", "Harper", "Kendall", "Logan", "Parker", "Sawyer", "Blake", "Cameron"]
LAST = ["Lindqvist", "Okafor", "Brandt", "Novak", "Hale", "Castillo", "Mercer", "Ishikawa", "Duarte", "Kowalski",
        "Fairbanks", "Abernathy", "Sorensen", "Delgado", "Whitlock", "Nakamura", "Petrov", "Gallagher"]
DEPTS = {
    "IT": ["Systems Administrator", "Help Desk Analyst", "Network Engineer", "IT Manager"],
    "Security": ["Security Engineer", "IAM Analyst"],
    "Engineering": ["Software Engineer", "DevOps Engineer", "QA Engineer"],
    "Finance": ["AP Clerk", "Controller", "Staff Accountant", "AR Specialist"],
    "Sales": ["Account Executive", "Sales Ops Analyst"],
    "Operations": ["Plant Supervisor", "Logistics Coordinator", "Operations Manager"],
    "HR": ["HR Generalist", "Recruiter"],
}
SYSTEMS = {
    "ActiveDirectory": (["Domain Users", "VPN Users", "File Share - Dept"], ["Domain Admins"]),
    "Okta": (["Okta User"], ["Okta Super Admin"]),
    "NetSuite": (["AP Clerk - Create Vendor", "AP Approver - Release Payment",
                  "GL - Create Journal Entry", "GL - Approve Journal Entry", "AR - Apply Payment"], ["NetSuite Administrator"]),
    "Salesforce": (["Sales User", "Report Builder"], ["System Administrator"]),
    "AWS": (["ReadOnlyAccess", "DeveloperAccess"], ["AdministratorAccess", "IAMFullAccess", "CloudTrail - Delete Trail"]),
    "GitHub": (["Member"], ["Org Owner"]),
}
DEPT_SYSTEMS = {
    "IT": ["ActiveDirectory", "Okta", "AWS", "GitHub"],
    "Security": ["ActiveDirectory", "Okta", "AWS"],
    "Engineering": ["ActiveDirectory", "Okta", "AWS", "GitHub"],
    "Finance": ["ActiveDirectory", "Okta", "NetSuite"],
    "Sales": ["ActiveDirectory", "Okta", "Salesforce"],
    "Operations": ["ActiveDirectory", "Okta", "NetSuite"],
    "HR": ["ActiveDirectory", "Okta"],
}


def d(days_ago: int) -> str:
    return (AS_OF - timedelta(days=days_ago)).isoformat()


def main(out: Path) -> None:
    out.mkdir(parents=True, exist_ok=True)
    people, accounts, ents = [], [], []
    used = set()
    for i in range(1, 61):
        while True:
            name = f"{rng.choice(FIRST)} {rng.choice(LAST)}"
            if name not in used:
                used.add(name)
                break
        dept = rng.choice(list(DEPTS))
        status, term = "active", ""
        roll = rng.random()
        if roll < 0.08:
            status, term = "terminated", d(rng.randint(20, 200))
        elif roll < 0.12:
            status = "leave"
        people.append({"employee_id": f"E{i:04d}", "name": name, "department": dept,
                       "title": rng.choice(DEPTS[dept]), "status": status, "termination_date": term})

    n = 0

    def add(system, username, emp, atype, priv, mfa, last, entitlements):
        nonlocal n
        n += 1
        aid = f"A{n:05d}"
        accounts.append({"account_id": aid, "system": system, "username": username, "employee_id": emp,
                         "account_type": atype, "privileged": str(priv).lower(), "mfa_enabled": str(mfa).lower(),
                         "last_login": last})
        ents.extend({"account_id": aid, "entitlement": e} for e in entitlements)

    for p in people:
        uname = (p["name"].split()[0][0] + p["name"].split()[1]).lower()
        for system in DEPT_SYSTEMS[p["department"]]:
            std, priv_ents = SYSTEMS[system]
            entitlements = [rng.choice(std)]
            priv = False
            if p["department"] in ("IT", "Security") and rng.random() < 0.35:
                entitlements.append(rng.choice(priv_ents)); priv = True
            elif rng.random() < 0.03:  # privilege creep outside IT/Security
                entitlements.append(rng.choice(priv_ents)); priv = True
            if system == "NetSuite" and rng.random() < 0.18:  # SoD conflicts
                pair = rng.choice([("AP Clerk - Create Vendor", "AP Approver - Release Payment"),
                                   ("GL - Create Journal Entry", "GL - Approve Journal Entry")])
                entitlements = list(dict.fromkeys(entitlements + list(pair)))
            if system == "AWS" and priv and rng.random() < 0.3:
                entitlements = list(dict.fromkeys(entitlements + ["IAMFullAccess", "CloudTrail - Delete Trail"]))
            mfa = rng.random() > (0.06 if priv else 0.1)
            if p["status"] == "terminated":
                term = date.fromisoformat(p["termination_date"])
                last = (term + timedelta(days=rng.randint(1, 10))).isoformat() if rng.random() < 0.15 \
                    else (term - timedelta(days=rng.randint(0, 5))).isoformat()
            elif rng.random() < 0.07:
                last = d(rng.randint(120, 400))
            elif rng.random() < 0.02:
                last = ""
            else:
                last = d(rng.randint(0, 30))
            add(system, uname, p["employee_id"], "human", priv, mfa, last, entitlements)

    # Orphans: former contractors / unknown owners
    for uname, system, priv in [("contractor.mbell", "ActiveDirectory", False), ("temp-it-02", "AWS", True),
                                ("jsmith-old", "Salesforce", False), ("vendor.acme", "NetSuite", False)]:
        std, priv_ents = SYSTEMS[system]
        add(system, uname, rng.choice(["", "E9001"]), "human", priv, False, d(rng.randint(10, 300)),
            [std[0]] + ([priv_ents[0]] if priv else []))
    # Service and shared accounts
    add("AWS", "svc-backup", "E0003", "service", True, False, d(0), ["AdministratorAccess"])
    add("ActiveDirectory", "svc-scanner", "", "service", True, False, d(1), ["Domain Admins"])
    add("ActiveDirectory", "frontdesk", "E0010", "shared", False, False, d(2), ["Domain Users"])
    add("NetSuite", "finance-shared", "E0021", "shared", True, False, d(5), ["NetSuite Administrator"])

    for fname, rows in [("hr_roster.csv", people), ("accounts.csv", accounts), ("entitlements.csv", ents)]:
        with (out / fname).open("w", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(rows[0]))
            w.writeheader(); w.writerows(rows)
    print(f"Wrote {len(people)} people, {len(accounts)} accounts, {len(ents)} entitlements to {out}/")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "sample_data"))
