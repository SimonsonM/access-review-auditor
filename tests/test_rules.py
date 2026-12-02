from datetime import date

from access_review_auditor.models import Account, Dataset, Person, Policy
from access_review_auditor.rules import risk_score, run

AS_OF = date(2026, 12, 1)


def person(eid, dept="Finance", status="active", term=None):
    return Person(eid, f"Person {eid}", dept, "Title", status, term)


def acct(aid, eid, *, system="Okta", atype="human", priv=False, mfa=True, last=date(2026, 11, 30), ents=()):
    return Account(aid, system, f"user{aid}", eid, atype, priv, mfa, last, list(ents))


def rules_for(accounts, people, policy=None):
    ds = Dataset({p.employee_id: p for p in people}, accounts, policy or Policy())
    return [f.rule for f in run(ds, AS_OF)]


def test_clean_account_has_no_findings():
    assert rules_for([acct("A1", "E1")], [person("E1")]) == []


def test_orphaned_account():
    assert rules_for([acct("A1", "E999")], [person("E1")]) == ["ORPHANED_ACCOUNT"]


def test_terminated_user_flags_login_after_termination():
    p = person("E1", status="terminated", term=date(2026, 10, 1))
    ds = Dataset({"E1": p}, [acct("A1", "E1", last=date(2026, 10, 5))], Policy())
    (f,) = run(ds, AS_OF)
    assert f.rule == "TERMINATED_USER_ACCESS" and f.severity == "critical"
    assert "login after termination" in f.detail


def test_dormant_respects_policy_threshold():
    a = acct("A1", "E1", last=date(2026, 8, 1))  # 122 days
    assert rules_for([a], [person("E1")], Policy(dormant_days=90)) == ["DORMANT_ACCOUNT"]
    assert rules_for([a], [person("E1")], Policy(dormant_days=180)) == []


def test_never_logged_in_is_dormant():
    assert rules_for([acct("A1", "E1", last=None)], [person("E1")]) == ["DORMANT_ACCOUNT"]


def test_privileged_without_mfa_is_critical():
    ds = Dataset({"E1": person("E1", dept="IT")}, [acct("A1", "E1", priv=True, mfa=False)], Policy())
    (f,) = run(ds, AS_OF)
    assert (f.rule, f.severity, f.control) == ("PRIVILEGED_WITHOUT_MFA", "critical", "IA-2(1)")


def test_excessive_privilege_outside_approved_departments():
    pol = Policy(privileged_departments=["IT"])
    assert rules_for([acct("A1", "E1", priv=True)], [person("E1", dept="Sales")], pol) == ["EXCESSIVE_PRIVILEGE"]
    assert rules_for([acct("A1", "E1", priv=True)], [person("E1", dept="IT")], pol) == []


def test_sod_conflict_across_systems():
    pol = Policy(sod_rules=[{"name": "AP", "left": "Create Vendor", "right": "Release Payment"}])
    accounts = [acct("A1", "E1", system="NetSuite", ents=["Create Vendor"]),
                acct("A2", "E1", system="Bank Portal", ents=["Release Payment"])]
    assert rules_for(accounts, [person("E1")], pol) == ["SOD_CONFLICT"]


def test_shared_account():
    assert "SHARED_ACCOUNT" in rules_for([acct("A1", "E1", atype="shared")], [person("E1")])


def test_findings_sorted_by_severity():
    accounts = [acct("A1", "E1", mfa=False), acct("A2", "E999")]
    ds = Dataset({"E1": person("E1")}, accounts, Policy())
    assert [f.severity for f in run(ds, AS_OF)] == ["high", "medium"]


def test_risk_score_bounds():
    assert risk_score([], 10) == 0
    assert risk_score([], 0) == 0
