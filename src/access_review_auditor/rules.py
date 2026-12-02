# Each rule is just a generator that yields Findings. To add a check, write a
# function with the same signature and add it to RULES at the bottom.
# Control IDs are NIST SP 800-53 Rev. 5.
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, asdict
from datetime import date

from .models import Account, Dataset

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
SEVERITY_WEIGHT = {"critical": 10, "high": 5, "medium": 2, "low": 1}


@dataclass
class Finding:
    rule: str
    severity: str
    control: str
    system: str
    account_id: str
    username: str
    owner: str
    detail: str
    remediation: str

    def to_dict(self) -> dict:
        return asdict(self)


def _owner(ds: Dataset, a: Account) -> str:
    p = ds.people.get(a.employee_id)
    return f"{p.name} ({p.employee_id})" if p else (a.employee_id or "—")


def orphaned(ds: Dataset, as_of: date):
    for a in ds.accounts:
        if a.account_type == "service" and not ds.policy.service_account_owners_required:
            continue
        if not a.employee_id or a.employee_id not in ds.people:
            yield Finding(
                "ORPHANED_ACCOUNT", "critical" if a.privileged else "high", "AC-2",
                a.system, a.account_id, a.username, _owner(ds, a),
                "No matching owner in the HR roster" + (" (privileged)" if a.privileged else ""),
                "Assign an accountable owner or disable the account",
            )


def terminated_active(ds: Dataset, as_of: date):
    for a in ds.accounts:
        p = ds.people.get(a.employee_id)
        if p and p.status == "terminated":
            when = f" on {p.termination_date}" if p.termination_date else ""
            used = a.last_login and p.termination_date and a.last_login > p.termination_date
            yield Finding(
                "TERMINATED_USER_ACCESS", "critical", "PS-4 / AC-2(3)",
                a.system, a.account_id, a.username, _owner(ds, a),
                f"Owner terminated{when}; account still enabled"
                + (f"; login after termination ({a.last_login})" if used else ""),
                "Disable immediately; review activity since termination" if used else "Disable immediately",
            )


def dormant(ds: Dataset, as_of: date):
    limit = ds.policy.dormant_days
    for a in ds.accounts:
        if a.account_type == "service":
            continue
        p = ds.people.get(a.employee_id)
        if p and p.status == "terminated":
            continue  # already reported as TERMINATED_USER_ACCESS, don't double count
        if a.last_login is None:
            detail, days = "Never logged in", None
        else:
            days = (as_of - a.last_login).days
            if days <= limit:
                continue
            detail = f"No login for {days} days (policy: {limit})"
        if p and p.status == "leave":
            detail += "; owner on leave"
        yield Finding(
            "DORMANT_ACCOUNT", "high" if a.privileged else "medium", "AC-2(3)",
            a.system, a.account_id, a.username, _owner(ds, a), detail,
            "Disable, or confirm business need with the owner's manager",
        )


def privileged_no_mfa(ds: Dataset, as_of: date):
    for a in ds.accounts:
        if a.privileged and not a.mfa_enabled and a.account_type != "service":
            yield Finding(
                "PRIVILEGED_WITHOUT_MFA", "critical", "IA-2(1)",
                a.system, a.account_id, a.username, _owner(ds, a),
                "Privileged interactive account without MFA",
                "Enforce phishing-resistant MFA before next login",
            )


def standard_no_mfa(ds: Dataset, as_of: date):
    for a in ds.accounts:
        if not a.privileged and not a.mfa_enabled and a.account_type == "human":
            yield Finding(
                "NO_MFA", "medium", "IA-2(2)",
                a.system, a.account_id, a.username, _owner(ds, a),
                "Interactive account without MFA", "Enroll in MFA",
            )


def shared_accounts(ds: Dataset, as_of: date):
    for a in ds.accounts:
        if a.account_type == "shared":
            yield Finding(
                "SHARED_ACCOUNT", "high" if a.privileged else "medium", "IA-2 / AC-2(9)",
                a.system, a.account_id, a.username, _owner(ds, a),
                "Shared credential; actions are not attributable to a person",
                "Replace with named accounts or vault it in PAM with checkout",
            )


def excessive_privilege(ds: Dataset, as_of: date):
    allowed = {d.lower() for d in ds.policy.privileged_departments}
    if not allowed:
        return
    for a in ds.accounts:
        p = ds.people.get(a.employee_id)
        if a.privileged and p and p.status != "terminated" and p.department.lower() not in allowed:
            yield Finding(
                "EXCESSIVE_PRIVILEGE", "medium", "AC-6",
                a.system, a.account_id, a.username, _owner(ds, a),
                f"Privileged access held by {p.department} (outside approved departments)",
                "Confirm business justification or remove the privilege",
            )


def sod_conflicts(ds: Dataset, as_of: date):
    # Build person -> {entitlement: account} first so conflicts split across
    # two different systems still get caught.
    held: dict[str, dict[str, Account]] = defaultdict(dict)
    for a in ds.accounts:
        if a.employee_id:
            for e in a.entitlements:
                held[a.employee_id][e] = a
    for emp, ents in held.items():
        p = ds.people.get(emp)
        if p and p.status == "terminated":
            continue
        for rule in ds.policy.sod_rules:
            left, right = rule["left"], rule["right"]
            if left in ents and right in ents:
                a1, a2 = ents[left], ents[right]
                yield Finding(
                    "SOD_CONFLICT", rule.get("severity", "high"), "AC-5",
                    f"{a1.system} + {a2.system}" if a1.system != a2.system else a1.system,
                    f"{a1.account_id}, {a2.account_id}" if a1 is not a2 else a1.account_id,
                    a1.username, p.name + f" ({emp})" if p else emp,
                    f"{rule['name']}: holds '{left}' and '{right}'",
                    "Remove one side or document a compensating control",
                )


# Order here doesn't affect output (findings get sorted), it's just roughly worst-first.
RULES = [
    terminated_active, orphaned, privileged_no_mfa, sod_conflicts,
    shared_accounts, dormant, excessive_privilege, standard_no_mfa,
]


def run(ds: Dataset, as_of: date) -> list[Finding]:
    out = [f for rule in RULES for f in rule(ds, as_of)]
    out.sort(key=lambda f: (SEVERITY_ORDER[f.severity], f.rule, f.system, f.account_id))
    return out


def risk_score(findings: list[Finding], n_accounts: int) -> int:
    # Rough number for trending between review cycles. The *25 is arbitrary;
    # it just puts a "typical messy org" somewhere in the middle of the range.
    if not n_accounts:
        return 0
    raw = sum(SEVERITY_WEIGHT[f.severity] for f in findings) / n_accounts
    return min(100, round(raw * 25))
