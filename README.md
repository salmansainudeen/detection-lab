# detection-lab

A home detection-engineering lab: **Wazuh SIEM + Sysmon** on Windows, with **6 custom detections** mapped to **MITRE ATT&CK**. Each one has a Wazuh rule, a portable Sigma rule and the attack I use to trigger it ([attack-tests.md](attack-tests.md)). The alert screenshot and false-positive notes go in as each test passes.

## Architecture

```
Windows 11 endpoint                                     Wazuh manager
├─ Sysmon (SwiftOnSecurity config)  ─┐                  ├─ windows_eventchannel decoder
├─ Security log (4624/4625/4720/...) ├─ Wazuh agent ──► ├─ local_rules.xml (rules 100101-100107)
└─ PowerShell/Operational (4104)    ─┘                  └─ Dashboard: alerts + MITRE mapping
```

## Status (15 Dec 2026)

**What works and is shown in `evidence/`:** Sysmon installed and logging, the agent → manager → dashboard pipeline (after fixing a 5.5-hour clock skew), ~4,000 alerts mapped to ATT&CK, six level 12+ alerts triaged, and one false-positive tuning rule (100110) written.

**What isn't tested yet:** none of the six custom detections below has fired in my lab yet. Failed logons (Event 4625) do reach Wazuh and trigger its built-in rule 60122 (seen 5 Nov in my [soc-lab-journal](https://github.com/salmansainudeen/soc-lab-journal)), but my own rule 100101 hasn't been tested on top of it.

## Detections

| # | Detection | Log source | ATT&CK | Wazuh rule | Sigma | Status |
|---|---|---|---|---|---|---|
| 1 | Brute force (5+ failures in 2 min, same IP) | Security 4625 | T1110.001 | 100101 | `sigma/01` | Written, not tested yet |
| 2 | Password spray (one IP, 5+ usernames) | Security 4625 | T1110.003 | 100102 | `sigma/02` | Written, not tested yet |
| 3 | New account / added to Administrators | Security 4720, 4732 | T1136.001, T1098 | 100103-4 | `sigma/03` | Written, not tested yet |
| 4 | Suspicious PowerShell (encoded, IEX, download) | PowerShell 4104 | T1059.001 | 100105 | `sigma/04` | Written, not tested yet |
| 5 | Discovery commands (whoami, net, nltest) | Sysmon 1 | T1033, T1087 | 100106 | `sigma/05` | Written, not tested yet |
| 6 | Kerberoasting (RC4 service ticket) | Security 4769 (DC) | T1558.003 | 100107 | `sigma/06` | Written, not tested yet (needs the AD lab) |

A row changes to **Tested** only after the alert fires in my lab and the screenshot is saved in `evidence/`.

## Repo layout

```
wazuh/local_rules.xml   Wazuh custom rules (correlation: frequency, same/different field)
sigma/*.yml             The same detections as vendor-neutral Sigma rules
attack-tests.md         Exactly how I triggered each detection
evidence/               Alert screenshots + notes, one per detection
```

## Evidence

Rows 0 to 0c are done. Rows 1 to 6 fill in as each detection is tested: the attack command, the alert screenshot, and one line on false positives.

| # | Screenshot | What I saw / false positives |
|---|---|---|
| 0 | [Sysmon installed](evidence/00-sysmon-installed.webp) · [Operational log](evidence/00-sysmon-operational-log.png) | Sysmon 15.22 + SwiftOnSecurity config, service Running, 7,448 events logged |
| 0b | [Before: no results](evidence/01a-debug-no-results-clock-skew.webp) → [After: pipeline + MITRE](evidence/01-wazuh-pipeline-mitre.webp) | Agent → manager → indexer → dashboard working; ~4,000 alerts mapped to ATT&CK (Account Discovery, PowerShell, Command Shell…). Debugging note: the dashboard showed nothing until I found the Windows clock was ~5.5 h off, so every event looked like it came from the future. Fixed with time sync. |
| 0c | [Triage: level ≥12 alerts](evidence/02-triage-level12-plus.webp) | Triaged 6 high alerts: `whoami` = benign true positive (my test); rule 92213 = false positive (PowerShell policy test file), tuned with rule 100110; rule 204 = agent queue flood after restart; rule 92058 (`sdbinst.exe`, T1546.011) = benign true positive ([full triage](evidence/03-triage-92058-sdbinst.md)): the only installed shim is Microsoft's "Application Compatibility Fix Database" in `C:\Windows\AppPatch\CustomSDB\`, installed 31 Aug 2026 for ASUS/Windows compatibility. Gap found: process command lines weren't logged for this event, so enabling command-line logging is a follow-up. |
| 1 | Not tested yet | |
| 2 | Not tested yet | |
| 3 | Not tested yet | |
| 4 | Not tested yet | |
| 5 | Not tested yet | |
| 6 | Not tested yet | |


## Tuning log

| Date | Noisy rule | Root cause | Fix |
|---|---|---|---|
| 25 Nov 2026 | 92213 (level 15): "Executable file dropped in folder commonly used by malware" | PowerShell writes `__PSScriptPolicyTest_<random>.ps1` to `%TEMP%` at every start to test the execution policy. **False positive.** | Child rule **100110** (level 0) silences only that exact filename pattern written by `powershell.exe`/`pwsh.exe`. Any other drop into Temp still fires at level 15. |

## What I learned

So far, from the setup and triage above (more as each detection is tested):

- **Check the clock first.** The dashboard showed nothing because the Windows clock was ~5.5 hours off, so every event looked like it came from the future.
- **A level 15 alert can be noise.** Rule 92213 fired on PowerShell's own execution-policy test file. Tuning rule 100110 silences only that exact pattern, so any other drop into Temp still alerts.
- **Logging gaps show up in triage.** Rule 92058 had no process command line, so enabling command-line logging is a follow-up.

## How I'd explain it in an interview

**Why Sysmon when Windows already has logs?** Default Windows logging misses a lot. Sysmon adds process creation with full command lines and hashes (Event 1), network connections (3), file creation (11) and more. It's the difference between "something happened" and "here's exactly what ran".

**What's Event ID 1, and why does it matter?** Process creation: what ran, its command line, its parent process, the user and the file hash. Most attacks have to run *something*, so it's the most useful single event in endpoint detection.

**Why Sigma as well as Wazuh rules?** Sigma is vendor-neutral. The same rule converts to Splunk SPL, Microsoft Sentinel KQL or Elastic queries. Writing in Sigma shows I can take detections to any SIEM.

**How does rule 100101 work?** It watches Wazuh's built-in failed-logon rule (60122) and fires when it sees 5 matches from the *same IP* within 120 seconds, using `frequency`, `timeframe` and `same_field`.

**How do you tell brute force from a spray?** Brute force means many attempts against one account. A spray means a few attempts against many accounts. Rule 100102 adds `different_field` on the username, so it only fires when the targets differ.

**What's Kerberoasting, and why is RC4 the signal?** Any domain user can request a service ticket for an account with an SPN. The ticket is encrypted with that account's password hash, so an attacker cracks it offline. Modern environments use AES, so an RC4 (0x17) request stands out.

**Biggest false-positive risk?** Discovery commands (rule 100106). Admins run `whoami` and `ipconfig` all day. On its own it's low severity, and it gets valuable when it chains with other alerts from the same host.

---
_Rules written with AI assistance. I built and run the lab; the Status table above shows exactly what has been tested._
