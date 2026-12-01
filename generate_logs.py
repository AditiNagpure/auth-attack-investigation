"""
Authentication Attack Investigation - synthetic log generator
Produces three CSVs shaped like Microsoft Entra / Sentinel tables:
  SigninLogs.csv, AADUserRiskEvents.csv, AuditLogs.csv

All data is synthetic. IPs use RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) so no real host is implicated.
Run:  python generate_logs.py
"""

import csv
import random
import uuid
from datetime import datetime, timedelta, timezone

random.seed(42)  # same output every run -> your report numbers stay stable

TENANT = "kaizenworks.co"
START = datetime(2026, 10, 12, 0, 0, tzinfo=timezone.utc)   # 7-day window
DAYS = 7
VICTIM = f"r.mehta@{TENANT}"

# ---------------------------------------------------------------- users
USERS = [
    ("r.mehta", "Rohan Mehta", "Nagpur"),
    ("a.kulkarni", "Anjali Kulkarni", "Pune"),
    ("s.deshmukh", "Sameer Deshmukh", "Nagpur"),
    ("p.iyer", "Priya Iyer", "Mumbai"),
    ("k.joshi", "Karan Joshi", "Pune"),
    ("n.rao", "Neha Rao", "Nagpur"),
    ("v.patil", "Vikram Patil", "Mumbai"),
    ("m.shah", "Meera Shah", "Nagpur"),
    ("d.gupta", "Dev Gupta", "Pune"),
    ("t.nair", "Tara Nair", "Mumbai"),
    ("h.verma", "Harsh Verma", "Nagpur"),
    ("l.pande", "Lata Pande", "Nagpur"),
]

# Each user gets a stable "home" IP + ISP, like a real office/home connection
LEGIT_ISPS = [("AS55836", "Reliance Jio"), ("AS24560", "Bharti Airtel"),
              ("AS45609", "Bharti Airtel Mobile")]
USER_HOME = {}
for i, (alias, name, city) in enumerate(USERS):
    asn, isp = random.choice(LEGIT_ISPS)
    USER_HOME[alias] = {"ip": f"192.0.2.{10 + i}", "asn": asn, "isp": isp,
                        "city": city, "name": name}

LEGIT_APPS = ["Microsoft Teams", "Office 365 Exchange Online", "Microsoft 365 Portal",
              "SharePoint Online", "OneDrive"]
LEGIT_UA = [
    ("Chrome 130", "Windows 11", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/130.0"),
    ("Edge 130", "Windows 11", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Edg/130.0"),
    ("Mobile Safari", "iOS 18", "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0) Mobile/15E148"),
]

# ---------------------------------------------------------------- attacker
# 9 IPs across 3 hosting/VPN ASNs (typical for spray/brute-force tooling)
ATTACK_IPS = [
    ("203.0.113.21", "AS9009", "M247 Europe", "Netherlands", "Amsterdam"),
    ("203.0.113.22", "AS9009", "M247 Europe", "Netherlands", "Amsterdam"),
    ("203.0.113.57", "AS9009", "M247 Europe", "Romania", "Bucharest"),
    ("198.51.100.14", "AS14061", "DigitalOcean", "Germany", "Frankfurt"),
    ("198.51.100.15", "AS14061", "DigitalOcean", "Germany", "Frankfurt"),
    ("198.51.100.88", "AS14061", "DigitalOcean", "United Kingdom", "London"),
    ("198.51.100.140", "AS16276", "OVH SAS", "France", "Roubaix"),
    ("198.51.100.141", "AS16276", "OVH SAS", "France", "Roubaix"),
    ("198.51.100.199", "AS16276", "OVH SAS", "Poland", "Warsaw"),
]
SUCCESS_IP = ATTACK_IPS[0]           # the IP that finally gets in
ATTACK_UA = "python-requests/2.31.0"  # scripted tooling
ATTACK_START = datetime(2026, 10, 17, 21, 14, tzinfo=timezone.utc)  # 02:44 IST, 18 Oct

RESULT = {
    "0": "Success",
    "50126": "Invalid username or password",
    "50053": "Account is locked (Smart Lockout)",
    "50074": "Strong authentication is required",
    "50076": "MFA required due to location change",
}

signins, risks, audits = [], [], []


def signin(ts, upn, name, ip, asn, isp, country, city, result, app, client,
           browser, os_, ua, ca_status, auth_req, risk="none"):
    signins.append({
        "TimeGenerated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "UserPrincipalName": upn,
        "UserDisplayName": name,
        "IPAddress": ip,
        "AutonomousSystemNumber": asn,
        "ISP": isp,
        "Country": country,
        "City": city,
        "ResultType": result,
        "ResultDescription": RESULT[result],
        "AppDisplayName": app,
        "ClientAppUsed": client,
        "Browser": browser,
        "OperatingSystem": os_,
        "UserAgent": ua,
        "ConditionalAccessStatus": ca_status,
        "AuthenticationRequirement": auth_req,
        "RiskLevelDuringSignIn": risk,
        "CorrelationId": str(uuid.uuid4()),
    })


# ---------------------------------------------------------------- 1. baseline
# Normal working-hours activity (09:00-19:00 IST = 03:30-13:30 UTC), weekdays heavier
for day in range(DAYS):
    date = START + timedelta(days=day)
    weekend = date.weekday() >= 5
    for alias, name, city in USERS:
        home = USER_HOME[alias]
        n = random.randint(0, 2) if weekend else random.randint(4, 9)
        for _ in range(n):
            ts = date + timedelta(hours=3.5 + random.random() * 10)
            browser, os_, ua = random.choice(LEGIT_UA)
            # ~4% genuine typos -> realistic background noise
            result = "50126" if random.random() < 0.04 else "0"
            signin(ts, f"{alias}@{TENANT}", name, home["ip"], home["asn"], home["isp"],
                   "India", city, result, random.choice(LEGIT_APPS), "Browser",
                   browser, os_, ua,
                   "success" if result == "0" else "notApplied",
                   "multiFactorAuthentication")

# ---------------------------------------------------------------- 2. attack
t = ATTACK_START

# Phase A: password spray across 5 other users (low and slow, 1 try each per IP)
spray_targets = ["a.kulkarni", "s.deshmukh", "n.rao", "m.shah", "h.verma"]
for alias in spray_targets:
    for ip, asn, isp, country, city in random.sample(ATTACK_IPS, 6):
        t += timedelta(seconds=random.randint(4, 15))
        signin(t, f"{alias}@{TENANT}", USER_HOME[alias]["name"], ip, asn, isp, country,
               city, "50126", "Office 365 Exchange Online", "IMAP4", "", "", ATTACK_UA,
               "notApplied", "singleFactorAuthentication")
spray_end = t

# Phase B: focused brute force on the victim, rotating IPs
t += timedelta(minutes=2)
attempts = 0
for i in range(184):
    ip, asn, isp, country, city = ATTACK_IPS[i % len(ATTACK_IPS)]
    t += timedelta(seconds=random.randint(6, 14))
    # Smart Lockout kicks in in two bursts
    result = "50053" if (60 <= i < 72 or 130 <= i < 140) else "50126"
    signin(t, VICTIM, "Rohan Mehta", ip, asn, isp, country, city, result,
           "Office 365 Exchange Online", "IMAP4", "", "", ATTACK_UA,
           "notApplied", "singleFactorAuthentication", risk="medium")
    attempts += 1

# Phase C: success over legacy IMAP (no MFA possible -> CA not applied)
t += timedelta(seconds=11)
success_time = t
ip, asn, isp, country, city = SUCCESS_IP
signin(t, VICTIM, "Rohan Mehta", ip, asn, isp, country, city, "0",
       "Office 365 Exchange Online", "IMAP4", "", "", ATTACK_UA,
       "notApplied", "singleFactorAuthentication", risk="high")

# Phase D: attacker tries the browser portal -> blocked by MFA, then succeeds
# after the victim approves a push (MFA fatigue)
for k in range(3):
    t += timedelta(seconds=random.randint(40, 90))
    signin(t, VICTIM, "Rohan Mehta", ip, asn, isp, country, city, "50074",
           "Microsoft 365 Portal", "Browser", "Firefox 131", "Linux",
           "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
           "failure", "multiFactorAuthentication", risk="high")
t += timedelta(seconds=52)
portal_success = t
signin(t, VICTIM, "Rohan Mehta", ip, asn, isp, country, city, "0",
       "Microsoft 365 Portal", "Browser", "Firefox 131", "Linux",
       "Mozilla/5.0 (X11; Linux x86_64; rv:131.0) Firefox/131.0",
       "success", "multiFactorAuthentication", risk="high")

# Victim's own sign-in from Nagpur next morning (09:20 IST) - sets up impossible travel
victim_morning = datetime(2026, 10, 18, 3, 50, tzinfo=timezone.utc)
home = USER_HOME["r.mehta"]
signin(victim_morning, VICTIM, "Rohan Mehta", home["ip"], home["asn"], home["isp"],
       "India", "Nagpur", "0", "Microsoft Teams", "Browser", "Chrome 130",
       "Windows 11", LEGIT_UA[0][2], "success", "multiFactorAuthentication", risk="medium")

# ---------------------------------------------------------------- 3. risk events
def risk(ts, rtype, level, ip, loc, timing):
    risks.append({
        "TimeGenerated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "UserPrincipalName": VICTIM,
        "RiskEventType": rtype,
        "RiskLevel": level,
        "RiskState": "atRisk",
        "IpAddress": ip,
        "Location": loc,
        "DetectionTimingType": timing,
        "Source": "IdentityProtection",
    })

risk(ATTACK_START + timedelta(minutes=20), "passwordSpray", "high",
     ATTACK_IPS[3][0], "Frankfurt, DE", "offline")
risk(success_time, "unfamiliarFeatures", "high", SUCCESS_IP[0], "Amsterdam, NL", "realtime")
risk(success_time, "anonymizedIPAddress", "medium", SUCCESS_IP[0], "Amsterdam, NL", "realtime")
risk(portal_success + timedelta(minutes=5), "mfaFraud", "high",
     SUCCESS_IP[0], "Amsterdam, NL", "offline")
risk(victim_morning, "impossibleTravel", "medium", home["ip"], "Nagpur, IN", "offline")

# ---------------------------------------------------------------- 4. audit logs
def audit(ts, op, category, target, ip, initiated_by=VICTIM, result="success"):
    audits.append({
        "TimeGenerated": ts.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "OperationName": op,
        "Category": category,
        "Result": result,
        "InitiatedBy": initiated_by,
        "InitiatedByIP": ip,
        "TargetResource": target,
    })

# Background admin noise
for day in range(DAYS):
    ts = START + timedelta(days=day, hours=6 + random.random() * 4)
    audit(ts, random.choice(["Update user", "Add member to group", "Update group"]),
          "UserManagement", f"{random.choice(USERS)[0]}@{TENANT}",
          "192.0.2.50", initiated_by=f"it.admin@{TENANT}")

# Post-compromise persistence
audit(portal_success + timedelta(minutes=3), "User registered security info",
      "UserManagement", f"{VICTIM} (Authenticator app: 'Pixel 7')", SUCCESS_IP[0])
audit(portal_success + timedelta(minutes=6), "Consent to application",
      "ApplicationManagement", "Mail Sync Pro (Mail.Read, Mail.Send, offline_access)",
      SUCCESS_IP[0])
audit(portal_success + timedelta(minutes=9), "Update user", "UserManagement",
      f"{VICTIM} (MobilePhone changed)", SUCCESS_IP[0])

# ---------------------------------------------------------------- write
def write(name, rows):
    rows.sort(key=lambda r: r["TimeGenerated"])
    with open(name, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=rows[0].keys())
        w.writeheader()
        w.writerows(rows)
    print(f"{name:<24} {len(rows):>5} rows")

write("SigninLogs.csv", signins)
write("AADUserRiskEvents.csv", risks)
write("AuditLogs.csv", audits)

print("\nGround truth (keep out of your report until you've found it with KQL):")
print(f"  Spray failures:        {len(spray_targets) * 6} across {len(spray_targets)} users")
print(f"  Brute-force attempts:  {attempts} on {VICTIM}")
print(f"  Attack window:         {ATTACK_START:%H:%M:%S} -> {portal_success:%H:%M:%S} UTC")
print(f"  Attacker IPs / ASNs:   {len(ATTACK_IPS)} / {len({a[1] for a in ATTACK_IPS})}")
print(f"  First success (IMAP):  {success_time:%H:%M:%S} UTC from {SUCCESS_IP[0]}")