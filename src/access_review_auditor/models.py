# Loading the three CSV exports + policy file into plain dataclasses.
from __future__ import annotations

import csv
import tomllib
from dataclasses import dataclass, field
from datetime import date
from pathlib import Path

TRUE = {"true", "yes", "y", "1"}


def _bool(v: str) -> bool:
    return (v or "").strip().lower() in TRUE


def _date(v: str) -> date | None:
    v = (v or "").strip()
    return date.fromisoformat(v) if v else None


@dataclass
class Person:
    employee_id: str
    name: str
    department: str
    title: str
    status: str  # active | leave | terminated
    termination_date: date | None


@dataclass
class Account:
    account_id: str
    system: str
    username: str
    employee_id: str
    account_type: str  # human | service | shared
    privileged: bool
    mfa_enabled: bool
    last_login: date | None
    entitlements: list[str] = field(default_factory=list)


@dataclass
class Policy:
    dormant_days: int = 90
    privileged_departments: list[str] = field(default_factory=list)
    sod_rules: list[dict] = field(default_factory=list)
    service_account_owners_required: bool = True


@dataclass
class Dataset:
    people: dict[str, Person]
    accounts: list[Account]
    policy: Policy


def _rows(path: Path) -> list[dict]:
    # utf-8-sig because Excel likes to save CSVs with a BOM, which breaks the first header name
    with path.open(newline="", encoding="utf-8-sig") as f:
        return [{k.strip(): (v or "").strip() for k, v in r.items()} for r in csv.DictReader(f)]


def load(roster: Path, accounts: Path, entitlements: Path, policy: Path | None) -> Dataset:
    people = {
        r["employee_id"]: Person(
            r["employee_id"], r["name"], r["department"], r.get("title", ""),
            r["status"].lower(), _date(r.get("termination_date", "")),
        )
        for r in _rows(roster)
    }
    accts = {
        r["account_id"]: Account(
            r["account_id"], r["system"], r["username"], r.get("employee_id", ""),
            r.get("account_type", "human").lower(), _bool(r.get("privileged", "")),
            _bool(r.get("mfa_enabled", "")), _date(r.get("last_login", "")),
        )
        for r in _rows(accounts)
    }
    for r in _rows(entitlements):
        # entitlements for accounts missing from accounts.csv get dropped (stale export rows)
        if r["account_id"] in accts:
            accts[r["account_id"]].entitlements.append(r["entitlement"])

    pol = Policy()
    if policy:
        raw = tomllib.loads(policy.read_text(encoding="utf-8"))
        pol = Policy(
            dormant_days=raw.get("dormant_days", 90),
            privileged_departments=raw.get("privileged_departments", []),
            sod_rules=raw.get("sod", []),
            service_account_owners_required=raw.get("service_account_owners_required", True),
        )
    return Dataset(people, list(accts.values()), pol)
