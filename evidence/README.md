# Evidence

Screenshots, alert JSON and notes behind the README's Status and Evidence tables.

| File | Shows |
|---|---|
| `00-sysmon-installed.webp` | Sysmon 15.22 installed, service running |
| `00-sysmon-operational-log.png` | Sysmon Operational log filling up |
| `01a-debug-no-results-clock-skew.webp` | Dashboard empty because of a ~5.5 h clock skew |
| `01-wazuh-pipeline-mitre.webp` | Pipeline working after the time fix, alerts mapped to ATT&CK |
| `02-triage-level12-plus.webp` | Level 12+ alerts I triaged |
| `03-triage-92058-sdbinst.md` | Full triage write-up for rule 92058 |
| `04-detection-01-brute-force-*` | Detection 1, rule 100101: event, rule and alert JSON |
| `04-detection-02-password-spray-*` | Detection 2, rule 100102: event, rule and alert JSON |
| `04-detection-03-new-user-*`, `04-detection-04-admin-group-add-*`, `04-detection-03-new-admin-100103-100104.json` | Detection 3, rules 100103 and 100104: account created, then added to Administrators |
| `04-detection-05-powershell-iex-*`, `04-detection-04-powershell-100105.json` | Detection 4, rule 100105: suspicious PowerShell |
| `04-detection-06-discovery-*`, `04-detection-05-discovery-100106.json` | Detection 5, rule 100106: discovery commands |

Detections 1 to 5 were tested on 21 Dec 2026. Detection 6 (Kerberoasting) has no evidence yet, because it needs the AD lab.
