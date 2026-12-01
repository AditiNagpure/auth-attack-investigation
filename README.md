# Authentication Attack Investigation

An end-to-end SOC investigation of a credential attack against a Microsoft Entra ID tenant: from 628 raw sign-in events to a confirmed account takeover, a confidence-rated analysis, and an ordered containment plan.

**→ [Read the incident report](REPORT.md)**

![Attack timeline](images/attack_timeline.png)

## What happened (short version)

An attacker on 9 hosting-provider IPs sprayed 5 accounts, then brute-forced one for 31 minutes. They got in over **legacy IMAP, which bypassed MFA**, passed MFA on the web portal after 3 push prompts, and set up three persistence mechanisms within 13 minutes. Microsoft flagged the spray 18 minutes *before* the compromise, but the SOC only noticed **5 h 58 min after**.

## What this project demonstrates

- **KQL threat hunting** across `SigninLogs`, `AADUserRiskEvents` and `AuditLogs` in Azure Data Explorer (7 investigation queries + 3 verification queries)
- **Timeline reconstruction**, turning 219 attacker events into 5 attack phases and 12 key events
- **Competing-hypothesis analysis**, with a separate confidence level for each claim rather than a single verdict
- **Catching a flaw in my own detection logic.** The first attacker-IP threshold missed 1 of 9 IPs; it was found by cross-checking and fixed (see Report §6)
- **Containment sequencing**, which removes attacker persistence before the password reset, plus a query-based verification plan

## Repository structure

| Path | Contents |
|---|---|
| `REPORT.md` | Final incident report |
| `SCENARIO.md` | Case brief the investigation started from |
| `findings.md` | Working notes compiled during the investigation |
| `queries.kql` | All KQL queries (Q1–Q7, V1–V3) |
| `generate_logs.py` | Synthetic log generator (fixed seed, reproducible) |
| `SigninLogs.csv`, `AADUserRiskEvents.csv`, `AuditLogs.csv` | Generated datasets |
| `query-results/` | CSV exports of each query result |
| `evidence/` | Screenshots of each query run |
| `images/` | Timeline diagram used in the report |

## Reproduce it

1. Run `python generate_logs.py` (Python 3, standard library only) to create the three CSVs.
2. Create a free Azure Data Explorer cluster at [aka.ms/kustofree](https://aka.ms/kustofree). No Azure subscription is needed.
3. Ingest each CSV as a table with the same name (`TimeGenerated` as datetime, `ResultType` as string).
4. Run the queries in `queries.kql` in order.

## Data note

All data is synthetic. Kaizenworks is a fictional organisation, and IP addresses come from RFC 5737 documentation ranges, so no real host or person is involved. The log schemas mirror Microsoft Entra ID / Sentinel tables.
