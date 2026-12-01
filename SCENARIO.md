# Scenario: Credential Attack on a Kaizenworks Mailbox

**Organisation:** Kaizenworks (fictional), 12 staff across Nagpur, Pune and Mumbai, on Microsoft 365 with Entra ID.
**Log window:** 12–18 Oct 2026 (7 days, UTC).
**All data is synthetic.** IPs come from RFC 5737 documentation ranges; no real host is involved.

## What the SOC sees first

On the morning of 18 Oct, Identity Protection flags **r.mehta@kaizenworks.co** with an *impossible travel* alert: a sign-in from Nagpur at 09:20 IST, a few hours after activity attributed to the same account from Amsterdam. Rohan says he was asleep and did not travel.

## What normal looks like

- Staff sign in during Indian working hours (roughly 09:00–19:00 IST).
- Each user connects from one home/office IP on an Indian ISP (Jio or Airtel).
- Sign-ins are browser-based, satisfy MFA, and pass Conditional Access.
- Occasional failed logins (typos) are normal background noise.

## Your investigation questions

1. How many failed attempts hit the account, over what time window, and from how many IPs and ASNs?
2. Was it targeted at one user, or were others probed too?
3. Did the attacker get in? When, from where, and through which protocol?
4. Why didn't MFA stop it?
5. What did the attacker do after getting in?
6. How confident are you that this is a real compromise and not legitimate travel or VPN use?

## Data sources

| File | Mirrors | Use it for |
|---|---|---|
| `SigninLogs.csv` | Entra `SigninLogs` | Failures, successes, IPs, ASNs, client apps, MFA/CA status |
| `AADUserRiskEvents.csv` | Identity Protection risk detections | Microsoft's own risk signals on the account |
| `AuditLogs.csv` | Entra `AuditLogs` | Post-compromise changes (MFA methods, app consents, profile edits) |

## Rule for yourself

Every number in the final report must come from a KQL query you wrote and saved — not from this brief or the generator script.
