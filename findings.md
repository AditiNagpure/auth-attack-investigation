# Findings — Authentication Attack Investigation

## Headline numbers (source: Q6 v2)

| Metric | Value |
|---|---|
| Total attempts from attacker infrastructure | 219 |
| Failed / successful | 217 / 2 |
| Failures against r.mehta | 187 (162 wrong password, 22 Smart Lockout, 3 MFA challenges) |
| Accounts targeted | 6 (r.mehta + 5 sprayed) |
| Source IPs / ASNs / countries | 9 / 3 / 6 |
| Attack window | 42 min, 21:14:13–21:56:31 UTC, 17 Oct 2026 |
| Microsoft spray alert → compromise | 18 min |
| Compromise → SOC detection (impossible travel) | 5 h 58 min |

## Detection gap
Initial attacker-IP rule (≥3 targeted accounts) missed 198.51.100.199 (OVH, Poland),
which made 21 attempts against only 2 accounts. Rule revised to ≥3 accounts OR ≥10 failures.

## Incident timeline (source: Q7)

| # | UTC (17–18 Oct) | IST (18 Oct) | Source | Event | Evidence |
|---|---|---|---|---|---|
| 1 | 21:14:13 – 21:19:05 | 02:44 – 02:49 | SigninLogs | Password spray on 5 other accounts | 30 failures, 9 IPs |
| 2 | 21:21:14 – 21:52:12 | 02:51 – 03:22 | SigninLogs | Brute force on r.mehta via IMAP | 184 failures (incl. 22 Smart Lockouts), 9 IPs |
| 3 | 21:34:00 | 03:04 | IdentityProtection | `passwordSpray` alert, high | 198.51.100.14, Frankfurt — no action taken |
| 4 | **21:52:23** | **03:22** | SigninLogs | **COMPROMISE: IMAP login, single-factor, CA not applied** | 203.0.113.21, M247, Amsterdam |
| 5 | 21:52:23 | 03:22 | IdentityProtection | `unfamiliarFeatures` (high), `anonymizedIPAddress` (medium) | Same IP |
| 6 | 21:53:26 – 21:55:39 | 03:23 – 03:25 | SigninLogs | 3 MFA push challenges on M365 Portal (50074) | Same IP |
| 7 | 21:56:31 | 03:26 | SigninLogs | Portal login, MFA satisfied | Same IP — probable MFA fatigue |
| 8 | 21:59:31 | 03:29 | AuditLogs | Attacker registers own Authenticator ('Pixel 7') | Same IP |
| 9 | 22:01:31 | 03:31 | IdentityProtection | `mfaFraud` alert, high | Same IP |
| 10 | 22:02:31 | 03:32 | AuditLogs | OAuth consent: "Mail Sync Pro" (Mail.Read, Mail.Send, offline_access) | Same IP |
| 11 | 22:05:31 | 03:35 | AuditLogs | Mobile phone number changed | Same IP |
| 12 | 03:50:00 (18 Oct) | 09:20 | SigninLogs + IdentityProtection | Real user signs in from home; `impossibleTravel` alert | 192.0.2.10, Nagpur — **first alert the SOC saw** |

### Key intervals
- Spray alert → compromise: **18 min** (alert went unactioned)
- Brute force duration: **31 min**, 184 attempts (~1 every 10 s)
- IMAP compromise → MFA-satisfied portal login: **4 min**
- Portal login → all 3 persistence actions complete: **9 min**
- Compromise → SOC detection: **5 h 58 min**

## Analysis

### Competing hypotheses
| Hypothesis | Evidence for | Evidence against | Verdict |
|---|---|---|---|
| **H1. External credential attack leading to account takeover** | 217 failures from 9 hosting/VPN IPs in 42 min; scripted user agent (`python-requests`); success 11 s after last failure; 3 persistence actions from the attacker IP within 9 min | — | **Supported** |
| **H2. Legitimate user travelling or on a VPN** | Sign-ins came from abroad | 6 countries in 42 min is physically impossible; user signed in from home in Nagpur at 09:20 IST; attack ran 02:44–03:35 IST; no personal VPN uses rotating hosting IPs | **Rejected** |
| **H3. Misconfigured mail client retrying an old password** | Failures were over IMAP | A broken client retries from the user's own IP, not 9 foreign IPs; it would not also target 5 other accounts or register a new authenticator | **Rejected** |
| **H4. Authorised penetration test** | Activity resembles common red-team tooling | Cannot be ruled out from logs alone | **Open — confirm in parallel with containment** |

### Confidence by claim
| Claim | Confidence | Reasoning |
|---|---|---|
| A credential attack took place | **High** | Volume, IP rotation, hosting ASNs and scripted user agent are each indicative; together, no benign explanation fits |
| r.mehta's account was compromised | **High** | Successful sign-in from attacker IP, followed by account changes the real user would have no reason to make at 03:29 IST |
| MFA was bypassed via legacy IMAP | **High** | Success logged as single-factor with Conditional Access `notApplied` |
| The portal MFA was passed through MFA fatigue | **Moderate** | Logs show 3 challenges, then success, then an `mfaFraud` report — consistent with fatigue, but logs cannot show *why* the push was approved. Needs user interview and Authenticator logs |
| Mail was read or sent by the attacker | **Unknown** | The app consent grants Mail.Read/Mail.Send, but mailbox audit logs are not in this dataset |
| The 5 sprayed accounts were not compromised | **Moderate–High** | Q6 v2 shows only 2 successes from all 9 attacker IPs, both on r.mehta; password resets still recommended as a precaution |

### Root causes
1. **Legacy authentication (IMAP) enabled** — allowed single-factor sign-in, bypassing MFA and Conditional Access.
2. **Risk alerts not enforced** — `passwordSpray` fired 18 min before compromise with no automated response.
3. **Smart Lockout defeated by IP rotation** — 22 lockouts slowed but did not stop the attack.
4. **Push MFA without number matching** — vulnerable to fatigue approvals.
5. **User consent to third-party apps allowed** — let the attacker grant a persistent OAuth app.

### Evidence gaps
- No mailbox audit logs (e.g. `MailItemsAccessed`) — scope of data access unknown.
- No Authenticator / MFA provider logs — fatigue approval unconfirmed.
- No confirmation from the user or security owner (H4 open).
- Dataset is synthetic; IPs are RFC 5737 documentation ranges.

## Containment

**Pre-check (≤15 min):** confirm with the security owner that no authorised test was running (closes H4). Do not let this delay step 1.

| # | Action | Why this order | Owner |
|---|---|---|---|
| 1 | **Block sign-in** for r.mehta | Stops new attacker sessions immediately | SOC |
| 2 | **Revoke all sessions and refresh tokens** | Kills the attacker's live portal session | SOC |
| 3 | **Remove attacker's Authenticator ('Pixel 7')** and restore the original mobile number | Otherwise the attacker passes MFA after the reset | Identity team |
| 4 | **Revoke OAuth consent for "Mail Sync Pro"** and remove the app from the tenant | `offline_access` token survives a password reset | Identity team |
| 5 | **Check mailbox for inbox rules / forwarding** created after 21:52 UTC | Common BEC persistence; not visible in this dataset | Messaging team |
| 6 | **Reset password**, then re-enable sign-in; user re-registers MFA over a verified channel | Only safe once steps 2–4 are done | Identity team + user |
| 7 | **Block the 9 attacker IPs** (named location + Conditional Access block) | Short-term only — attackers rotate IPs | SOC |
| 8 | **Precautionary password reset** for the 5 sprayed accounts | No success seen (Q3), but they were targeted | Identity team |

### Hardening (closes the root causes)
| Root cause | Fix |
|---|---|
| Legacy auth enabled | Conditional Access policy blocking legacy authentication tenant-wide |
| Risk alerts not enforced | Risk-based CA: require password change on high user risk, block on high sign-in risk |
| Smart Lockout beaten by IP rotation | Block sign-ins from hosting/anonymiser IPs for users who don't need them |
| Push MFA fatigue | Enable number matching; move privileged users to phishing-resistant MFA (FIDO2) |
| User app consent allowed | Restrict consent to verified publishers; admin consent workflow for the rest |

## Verification — how we know containment worked

| Check | Query / evidence | Pass condition |
|---|---|---|
| V1. Attacker locked out | Sign-ins from the 9 attacker IPs after containment time | 0 successes |
| V2. Legacy auth closed | Successful sign-ins with `ClientAppUsed` = IMAP4/POP3/SMTP after policy rollout | 0 rows tenant-wide |
| V3. Persistence removed | AuditLogs: security info deletion, permission grant removal, password reset for r.mehta | All 3 present, in the right order |
| V4. User back to normal | r.mehta sign-ins for 7 days after re-enable | Only known IP/device, MFA satisfied, no risk detections |
| V5. No re-compromise | `AADUserRiskEvents` for all 6 targeted users, 14 days | No new high-risk detections |