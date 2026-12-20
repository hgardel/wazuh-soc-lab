# Phase 2: controlled scenarios

All tests run only in the isolated lab, with a snapshot before and after. Snapshot names are kept in Portuguese, as they appear in VirtualBox.

## Scenario 1: SSH brute force (ubuntu-endpoint)

Status: complete (16/10/2026)
Source: 192.168.56.1 (host, host-only network)
Target user: test account (omitted)
Manual attempts with a wrong password: 5

Results in Discover (agent.name:"ubuntu-endpoint" and rule.groups:"authentication_failed"):

| Rule | Level | Description | Occurrences |
|---|---|---|---|
| 5710 | 5 | Attempt to login using a non-existent user | 2 (17:52) |
| 5503 | 5 | PAM: user login failed | 5 |
| 5760 | 5 | sshd: authentication failed | several |
| 2502 | 10 | User missed the password more than one time (T1110) | 3 (17:53:27, 17:53:55, 17:54:18) |

Response: the brute force rule (2502) fired after about 4 recorded failures, using only default Wazuh rules.

Evidence: [cenario1-ssh-discover.png](../../evidence/cenario1-ssh-discover.png) (Discover, 19 hits, target user covered).

Post-test snapshot: "Fase 2 pos cenario 1"

## Scenario 2: Windows logon failures (local brute force)

**Technique:** T1110 (Brute Force), tactic Credential Access
**Agent:** windows-endpoint (Windows 11 with Sysmon, Wazuh agent)
**Source:** interactive logon on the lock screen, IP 127.0.0.1 (local test)

### Goal
Check whether Wazuh detects repeated password failures at Windows logon, both as individual events and as an aggregation alert, and whether the account lockout is recorded.

### Setup
- Logon failure auditing enabled (`auditpol /set /subcategory:"Logon" /failure:enable`).
- Lockout policy enabled on the test account, with a limit of invalid attempts.

### Execution
1. Lock screen (Win + L), wrong password several times in a row.
2. Machine restart and a new sequence of wrong attempts.
3. After the lockout, more attempts.

Total attempts with a wrong password (counted manually): 12.

### Results in Wazuh

| Event | Rule | Level | Notes |
|---|---|---|---|
| 4625 (logon failure) | 60122 | 5 | One alert per attempt, with "Unknown user or bad password" |
| 60204 (multiple failures) | 60204 | 10 | Fired on the 8th failure, at 14:03:56 (frequency 8) |
| 4740 (account locked out) | 60115 | 9 | Lockout recorded at 14:03:58 |

Total 4625 events recorded in the SIEM: 10.

### Analysis
- The individual rule (60122) confirms each attempt, but on its own it does not indicate an attack. A single failure can be a typo.
- Rule 60204 is the one that indicates a brute force pattern: many failures in a short time. It turned the individual events into an attack alert.
- The lockout (4740) shows the account was protected by the Windows policy. After the lockout, Windows does not evaluate the password, so some attempts may not generate 4625. The count in the SIEM ends up below the real total.
- MITRE: alert 60204 maps correctly to T1110. Alert 60115 also points to T1531 (Account Access Removal), which does not apply to a lockout. Recorded as a limitation of the default rule.

### Lessons
- Isolated events are not enough. Correlation by frequency is what produces a useful alert.
- Confirm the MITRE mapping of each rule before documenting it, because default rules are not always correct.
- Failure metrics in the SIEM must account for the lockout, otherwise the number is underestimated.

### Evidence
- Discover with the filter `agent.name:"windows-endpoint" and (data.win.system.eventID:"4625" or data.win.system.eventID:"4740")`.
- [cenario2-eventos-4625.png](../../evidence/cenario2-eventos-4625.png): Discover with `agent.name:"windows-endpoint" and data.win.system.eventID:"4625"` (10 hits, results list cropped to leave out the user and hostname).
- The screenshot of alerts 60204 and 60115 is pending upload.

### Snapshot
- "Fase 2 pos cenario 2" (16/10/2026, 20:48). The tests from that day were left out of it.

## Scenario 3: PowerShell with an encoded command

- **Status:** complete (31/10/2026)
- **Technique:** T1059.001 (Command and Scripting Interpreter: PowerShell), tactic Execution
- **Source:** Sysmon, event 1 (Process Create)
- **Environment:** `windows-endpoint` (Windows 11, Sysmon, agent 002) and `wazuh-server` 4.14.7, on an isolated host-only network. Local, controlled test.

### Goal
Check whether Wazuh detects the execution of PowerShell with `-EncodedCommand` through the CommandLine field of Sysmon event 1.

### Execution
In an elevated PowerShell on the endpoint, I ran this twice:

```
powershell -NoProfile -EncodedCommand aABvAHMAdABuAGEAbQBlAA==
```

The payload is Base64 in UTF-16LE. Decoded on the host, it results in `hostname`, a harmless command:

```
echo 'aABvAHMAdABuAGEAbQBlAA==' | base64 -d | iconv -f UTF-16LE -t UTF-8
```

DQL query used (Threat Hunting):

```
data.win.system.eventID:"1" and data.win.eventdata.commandLine:*EncodedCommand*
```

### Results

| Item | Value |
|---|---|
| Source event | Sysmon event 1 (Process Create) |
| Alerts generated | 2, one per execution (31/10/2026, about 16:56 and 16:59, local time) |
| Rule | 92057, file 0800-sysmon_id_1.xml |
| Description | Powershell.exe spawned a powershell process which executed a base64 encoded command |
| Level | 12 |
| Groups | sysmon, sysmon_eid1_detections, windows |
| Tactic and technique | Execution, PowerShell (T1059.001) |
| Latency | about 2 seconds, from the Sysmon event to the Wazuh alert |

### Event 1 fields (first alert)

| Field | Value |
|---|---|
| Image | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| OriginalFileName | PowerShell.EXE (same as the binary name, not renamed) |
| ParentImage | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| ParentCommandLine | `powershell.exe` (interactive shell, no arguments) |
| CommandLine | `powershell.exe -NoProfile -EncodedCommand aABvAHMAdABuAGEAbQBlAA=` |
| IntegrityLevel | High (elevated shell) |
| TerminalSessionId | 1 (interactive session) |
| CurrentDirectory | `C:\WINDOWS\system32\` |
| SHA256 | 60C9B29843624DD8AF6B6A7B26147753BE6AEEF65098B9A503CC50850AFE410F |

User and hostname were omitted for privacy. The second alert (about 16:59) was not opened individually.

### Enrichment (VirusTotal)
- I looked up the SHA256 of `powershell.exe` by search (hash only, the file was not uploaded).
- Result: 0 of 71 vendors flagged it as malicious. File name: PowerShell.EXE, 484 KB.
- Conclusion: the binary is the legitimate Windows PowerShell, with no malicious reputation.
- The sandbox reports show signals such as obfuscation tags and Sigma rules. They reflect the behavior of the tool itself in a sandbox (and, probably, the test environment). They do not indicate that the binary is malicious.
- PowerShell is a LOLBin. Hash reputation does not detect the abuse, which only shows up in the command line and the parent process. That is why rule 92057 looks at `commandLine` and `parentImage`, not at the hash.

### Analysis
- Rule 92057 requires two conditions: the parent process is `powershell.exe`, and the CommandLine contains `powershell.exe` followed by `-EncodedCommand` or an abbreviation (`-e`, `-ec`, `-enc` and variants). The two fields above meet the rule.
- Triage: **true positive for behavior, benign and expected activity** (lab test).
- A harmless payload produced a level 12 alert. The rule detects the technique, not the intent. In production, the analyst would decode the command and check the parent process, user, integrity level, time and frequency before escalating.
- Signals that would raise suspicion in production: an unexpected parent (Office, browser), a user outside the usual pattern, execution outside working hours, and a payload that downloads or runs remote code.
- The recorded CommandLine ends with a single `=`, unlike the planned command (`==`), probably a typing error. The rule fired anyway. Sysmon records the process creation, not the result of the execution.

### Limitations
- The rule depends on the parent process being PowerShell. I did not test execution from another parent (for example, CMD). That is a hypothesis to validate.
- I did not test obfuscation beyond the standard `-EncodedCommand`.
- Event 1 does not show the command output. Seeing the decoded content would require PowerShell Script Block Logging (event 4104), which was not enabled.
- It was a single payload, harmless and for testing.

### Evidence
Screenshots in [`evidence/`](../../evidence/) (no user or SID):
- [cenario3-alerta-92057.png](../../evidence/cenario3-alerta-92057.png): Threat Hunting, Events tab, level 12 alert 92057.
- [cenario3-dashboard-dql.png](../../evidence/cenario3-dashboard-dql.png): Dashboard with the DQL query and the 2 level 12 alerts.
- [cenario3-virustotal.png](../../evidence/cenario3-virustotal.png): SHA256 lookup on VirusTotal (0 of 71).

### Snapshots
- "Fase 2 pre cenario 3" and "Fase 2 pos cenario 3"
