# access-review-auditor

A small CLI for running user access reviews. You give it an HR roster plus account and entitlement exports. It tells you which accounts shouldn't exist, which ones are missing MFA, and who holds conflicting permissions. Each finding is tied to a NIST SP 800-53 control, so it drops straight into an audit workpaper.

![Access review report](docs/report.png)

I've worked with IAM and PAM tooling. The quarterly access review is usually still a spreadsheet exercise: export users, VLOOKUP against HR, eyeball the admins, sign off. It's slow, and the same problems keep turning up. This automates the cross-checking part so the reviewer can spend their time deciding what to revoke.

## Checks

| Rule | Severity | 800-53 | Flags |
|---|---|---|---|
| `TERMINATED_USER_ACCESS` | critical | PS-4, AC-2(3) | enabled accounts belonging to terminated staff (calls out logins after the term date) |
| `ORPHANED_ACCOUNT` | high, critical if privileged | AC-2 | no matching owner in the roster |
| `PRIVILEGED_WITHOUT_MFA` | critical | IA-2(1) | admin accounts with no MFA |
| `SOD_CONFLICT` | set per rule | AC-5 | one person holding both halves of a toxic pair, even across different systems |
| `SHARED_ACCOUNT` | medium/high | IA-2, AC-2(9) | shared logins where actions can't be tied to a person |
| `DORMANT_ACCOUNT` | medium/high | AC-2(3) | no login inside the policy window, or never logged in |
| `EXCESSIVE_PRIVILEGE` | medium | AC-6 | admin rights outside the departments you approve |
| `NO_MFA` | medium | IA-2(2) | regular accounts without MFA |

The risk score (0-100) is a rough severity-weighted findings-per-account number. It's useful for comparing one review cycle to the next, not much else.

## Running it

Needs Python 3.11+. There are no other dependencies, which matters if you're running it on a locked-down audit laptop.

```bash
git clone https://github.com/SimonsonM/access-review-auditor
cd access-review-auditor
pip install -e .

access-review-auditor \
  --roster sample_data/hr_roster.csv \
  --accounts sample_data/accounts.csv \
  --entitlements sample_data/entitlements.csv \
  --policy sample_data/policy.toml \
  --as-of 2026-12-01
```

```
Reviewed 191 accounts · 65 findings (critical 21, high 7, medium 37, low 0) · risk score 42/100
Report: out/report.html
```

You get three files in `out/`:
- `report.html` opens in any browser and has severity filters
- `findings.csv` is for whatever you track remediation in
- `findings.json` has the same data plus a summary block

Pass `--fail-on critical` (or `high`, etc.) and it exits 1 when anything at that level shows up. That's handy for a nightly job.

## Input format

`hr_roster.csv`
```
employee_id,name,department,title,status,termination_date
```
`status` is `active`, `leave`, or `terminated`.

`accounts.csv`
```
account_id,system,username,employee_id,account_type,privileged,mfa_enabled,last_login
```
`account_type` is `human`, `service`, or `shared`. Booleans accept true/false/yes/no/1/0. Dates are `YYYY-MM-DD`.

`entitlements.csv`
```
account_id,entitlement
```

`policy.toml` holds the things that change from one org to the next:

```toml
dormant_days = 90
privileged_departments = ["IT", "Security"]

[[sod]]
name = "Vendor creation vs. payment release"
left = "AP Clerk - Create Vendor"
right = "AP Approver - Release Payment"
severity = "high"
```

SoD rules are checked per person, not per account. That's on purpose: the conflict that actually gets missed is the one split across two systems (vendor setup in the ERP, payment release in the bank portal).

## Sample data

Everything in `sample_data/` is fake. `scripts/make_sample_data.py` generates it from a fixed seed: 60 made-up employees at a made-up manufacturer, with a known set of problems baked in. Rerun it any time:

```bash
python scripts/make_sample_data.py sample_data
```

## Tests

```bash
pip install -e ".[dev]"
pytest
```

## Limitations

- It only reads CSV exports right now. You have to pull those out of AD/Okta/AWS yourself.
- "Privileged" is whatever your export says it is. Garbage in, garbage out.
- Service accounts are skipped for dormancy and MFA checks, since those usually authenticate with keys. They still need an owner.
- Account type comes from the export, so it won't detect a shared account that's labeled `human`.

## Next up

- Direct pulls from Entra ID, Okta and AWS IAM
- Approve/revoke per finding, with an evidence export for the auditor
- Diffing two review cycles
- SOC 2 CC6 and ISO 27001 mappings alongside 800-53

MIT licensed.
