# detection-lab

A home detection-engineering lab: **Wazuh SIEM + Sysmon** on Windows, with **6 custom detections** mapped to **MITRE ATT&CK**. Each one has a Wazuh rule, a portable Sigma rule and the attack I use to trigger it ([attack-tests.md](attack-tests.md)). The alert screenshot and false-positive notes go in as each test passes.

## Architecture

```
Windows 11 endpoint                                     Wazuh manager
├─ Sysmon (SwiftOnSecurity config)  ─┐                  ├─ windows_eventchannel decoder
├─ Security log (4624/4625/4720/...) ├─ Wazuh agent ──► ├─ local_rules.xml (rules 100101-100107)
└─ PowerShell/Operational (4104)    ─┘                  └─ Dashboard: alerts + MITRE mapping
```

## Status (21 Dec 2026)

**What works and is shown in `evidence/`:** Sysmon installed and logging, the agent → manager → dashboard pipeline (after fixing a 5.5-hour clock skew), ~4,000 alerts mapped to ATT&CK, six level 12+ alerts triaged, and one false-positive tuning rule (100110) written.

**Tested 21 Dec 2026:** detections 1 to 5 (rules 100101 to 100106) fired in my lab, each with the alert JSON and a dashboard screenshot in `evidence/`. Rules 100103 to 100106 didn't fire on the first run; the fix is in the Tuning log below. **Not tested yet:** 6 (Kerberoasting), which needs the AD lab.

## Detections

| # | Detection | Log source | ATT&CK | Wazuh rule | Sigma | Status |
|---|---|---|---|---|---|---|
| 1 | Brute force (5+ failures in 2 min, same IP) | Security 4625 | T1110.001 | 100101 | `sigma/01` | **Tested 21 Dec 2026** |
| 2 | Password spray (one IP, 5+ usernames) | Security 4625 | T1110.003 | 100102 | `sigma/02` | **Tested 21 Dec 2026** |
| 3 | New account / added to Administrators | Security 4720, 4732 | T1136.001, T1098 | 100103-4 | `sigma/03` | **Tested 21 Dec 2026** |
| 4 | Suspicious PowerShell (encoded, IEX, download) | PowerShell 4104 | T1059.001 | 100105 | `sigma/04` | **Tested 21 Dec 2026** |
| 5 | Discovery commands (whoami, net, nltest) | Sysmon 1 | T1033, T1087 | 100106 | `sigma/05` | **Tested 21 Dec 2026** |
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

Rows 0 to 5 are done. Row 6 fills in as each detection is tested: the attack command, the alert screenshot, and one line on false positives.

| # | Screenshot | What I saw / false positives |
|---|---|---|
| 0 | [Sysmon installed](evidence/00-sysmon-installed.webp) · [Operational log](evidence/00-sysmon-operational-log.png) | Sysmon 15.22 + SwiftOnSecurity config, service Running, 7,448 events logged |
| 0b | [Before: no results](evidence/01a-debug-no-results-clock-skew.webp) → [After: pipeline + MITRE](evidence/01-wazuh-pipeline-mitre.webp) | Agent → manager → indexer → dashboard working; ~4,000 alerts mapped to ATT&CK (Account Discovery, PowerShell, Command Shell…). Debugging note: the dashboard showed nothing until I found the Windows clock was ~5.5 h off, so every event looked like it came from the future. Fixed with time sync. |
| 0c | [Triage: level ≥12 alerts](evidence/02-triage-level12-plus.webp) | Triaged the 6 level-12+ alerts in this window: four hits of rule 92213 (level 15, "executable dropped in a malware folder") = false positive, PowerShell's own AppLocker policy-test file, tuned with rule 100110; rule 204 = agent event queue flooded after a restart; rule 92058 (`sdbinst.exe`, T1546.011) = benign true positive ([full triage](evidence/03-triage-92058-sdbinst.md)): the only installed shim is Microsoft's "Application Compatibility Fix Database" in `C:\Windows\AppPatch\CustomSDB\`, installed 31 Aug 2026 for ASUS/Windows compatibility. Gap found: process command lines weren't logged for this event. **Fixed 21 Dec 2026:** command-line logging on; 4688 now carries the command line. (`whoami` from my own discovery test is a separate level-6 alert, rule 100106, a benign true positive.) |
| 1 | [Event](evidence/04-detection-01-brute-force-a-eventdata.png) · [Rule](evidence/04-detection-01-brute-force-b-rule.png) · [JSON](evidence/04-detection-01-brute-force-100101.json) | 6 failed `runas`-style logons as a non-existent user in 10 s. 100101 fired ~1.5 s after the 5th failure. `ipAddress` was `::1` (local seclogon logon, type 2), which is what `same_field` groups on. |
| 2 | [Event](evidence/04-detection-02-password-spray-a-eventdata.png) · [Rule](evidence/04-detection-02-password-spray-b-rule.png) · [JSON](evidence/04-detection-02-password-spray-100102.json) | One failure each for 5 users. 100102 fired on the **4th** user: a failure from test 1 was still inside the 10-min window, so brute force then spray from one source merge. 100101 did not fire on the spray. |
| 3 | [4720 event](evidence/04-detection-03-new-user-a-eventdata.png) · [100103](evidence/04-detection-03-new-user-b-rule.png) · [4732 event](evidence/04-detection-04-admin-group-add-a-eventdata.png) · [100104](evidence/04-detection-04-admin-group-add-b-rule.png) · [JSON](evidence/04-detection-03-new-admin-100103-100104.json) | `net user` + `net localgroup Administrators`, account deleted after. Both fired ~2 s later, after re-parenting (see Tuning log). Side finding: Sysmon logged the password from the `net user ... /add` command line, so command-line passwords end up in the SIEM. |
| 4 | [Event](evidence/04-detection-05-powershell-iex-a-eventdata.png) · [Rule](evidence/04-detection-05-powershell-iex-b-rule.png) · [JSON](evidence/04-detection-04-powershell-100105.json) | `IEX` caught. `-EncodedCommand` **missed**: 4104 logs the decoded script, not the flag. **Noisy:** 11 false positives in 4 min from an automation tool's PowerShell wrapper (`ToBase64String`, `$EncodedCommand`). |
| 5 | [Event](evidence/04-detection-06-discovery-a-eventdata.png) · [Rule](evidence/04-detection-06-discovery-b-rule.png) · [JSON](evidence/04-detection-05-discovery-100106.json) | `whoami /all`, `net user`, `systeminfo` all fired. **Noisy:** also fired 8× on `net user ... /add` and `/delete` (account changes, not discovery), because it matches the image only. |
| 6 | Not tested yet | |


## Tuning log

| Date | Noisy rule | Root cause | Fix |
|---|---|---|---|
| 25 Nov 2026 | 92213 (level 15): "Executable file dropped in folder commonly used by malware" | PowerShell writes `__PSScriptPolicyTest_<random>.ps1` to `%TEMP%` at every start to test whether AppLocker allows it to run a script. **False positive.** | Child rule **100110** (level 0) silences only that exact filename pattern written by `powershell.exe`/`pwsh.exe`. Any other drop into Temp still fires at level 15. |
| 21 Dec 2026 | 100103 to 100106 (never fired) | Stand-alone rules (`<decoded_as>`) are never checked: Wazuh evaluates rules as a tree and its built-in Windows rules claim the events first. | Made each a child of the deepest built-in rule for its event: 100103 → 60109, 100104 → **60154** (60144 wasn't deep enough: its child 60154 took the event), 100105 → 91802, 100106 → 61603. All fire. |
| 21 Dec 2026 | 100105 | Matches automation wrappers that build Base64 / `$EncodedCommand`; misses real `-EncodedCommand` launches. | Open: catch `-EncodedCommand` on the Sysmon 1 command line instead; whitelist known admin tooling. |
| 21 Dec 2026 | 100106 | Image-only match counts every `net.exe` use. | Open: require a discovery command line (e.g. `net user` without `/add`/`/delete`). |

## Sigma conversion check (21 Dec 2026)

All 6 Sigma rules convert to Splunk SPL without errors (`sigma convert -t splunk -p splunk_windows sigma/*.yml`, sigma-cli 1.0.6 / pySigma 0.11.23 / Splunk backend 1.1.3). Example, rule 05:

```
source="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1 Image IN ("*\\whoami.exe", "*\\net.exe", "*\\net1.exe", "*\\nltest.exe", "*\\systeminfo.exe")
```

What the check showed:
- **The Sigma rules are the base search only.** Rules 01 and 02 match single 4625 events; the "5 in 2 min" and "5 distinct users" logic lives in Wazuh rules 100101/100102. In Splunk you'd add it yourself, e.g. `| bin _time span=2m | stats count by _time, IpAddress | where count >= 5`.
- **Rule 02 filters `LogonType IN (3, 10)`** (network / RDP). My lab test used local logons (type 2), so the Sigma version would not have matched it. That's intended for real sprays, but it means the Wazuh test doesn't prove the Sigma rule.

## What I learned

From the setup, the triage and testing detections 1 to 5:

- **Check the clock first.** The dashboard showed nothing because the Windows clock was ~5.5 hours off, so every event looked like it came from the future.
- **A level 15 alert can be noise.** Rule 92213 fired on PowerShell's own AppLocker policy-test file. Tuning rule 100110 silences only that exact pattern, so any other drop into Temp still alerts.
- **Logging gaps show up in triage.** Rule 92058 had no process command line, so I turned on command-line logging (fixed 21 Dec).
- **A rule that never fires looks exactly like a quiet network.** Four of my rules were silently never checked. Only running the attack proved it.
- **Wazuh rules are a tree.** A custom rule has to sit under the most specific built-in rule for its event, or the built-in rule takes the event first.
- **Brute force and spray overlap.** Failures from the brute-force test were still in the spray rule's time window, so it fired one user early.
- **Know what the log actually records.** Event 4104 stores the decoded script, so a rule looking for `-EncodedCommand` there will never see it.
- **Every rule needs tuning after its first run.** The PowerShell rule flagged admin automation, and the discovery rule flagged account changes.
- **Command lines leak secrets.** The password typed in `net user ... /add` showed up in the SIEM.

## How I'd explain it in an interview

**Why Sysmon when Windows already has logs?** Default Windows logging misses a lot. Sysmon adds process creation with full command lines and hashes (Event 1), network connections (3), file creation (11) and more. It's the difference between "something happened" and "here's exactly what ran".

**What's Event ID 1, and why does it matter?** Process creation: what ran, its command line, its parent process, the user and the file hash. Most attacks have to run *something*, so it's the most useful single event in endpoint detection.

**Why Sigma as well as Wazuh rules?** Sigma is vendor-neutral. The same rule converts to Splunk SPL, Microsoft Sentinel KQL or Elastic queries. Writing in Sigma shows I can take detections to any SIEM.

**How does rule 100101 work?** It watches Wazuh's built-in failed-logon rule (60122) and fires when it sees 5 matches from the *same IP* within 120 seconds, using `frequency`, `timeframe` and `same_field`.

**How do you tell brute force from a spray?** Brute force means many attempts against one account. A spray means a few attempts against many accounts. Rule 100102 adds `different_field` on the username, so it only fires when the targets differ.

**What's Kerberoasting, and why is RC4 the signal?** Any domain user can request a service ticket for an account with an SPN. The ticket is encrypted with that account's password hash, so an attacker cracks it offline. Modern environments use AES, so an RC4 (0x17) request stands out.

**Biggest false-positive risk?** Discovery commands (rule 100106). Admins run `whoami` and `ipconfig` all day. On its own it's low severity, and it gets valuable when it chains with other alerts from the same host.
