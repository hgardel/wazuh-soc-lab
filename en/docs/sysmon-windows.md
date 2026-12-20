# Windows endpoint with Sysmon

## Goal
Collect process and file events from Windows and send them to Wazuh.

## Environment
- Wazuh 4.14.7 server on Ubuntu Server (VirtualBox, host-only network)
- Windows 11 endpoint (VirtualBox)
- Sysmon v15.22 with the SwiftOnSecurity configuration (`sysmonconfig-export.xml`)

## Sysmon installation
```powershell
Expand-Archive .\Sysmon.zip -DestinationPath .\Sysmon -Force
Expand-Archive .\sysmon-config-master.zip -DestinationPath .\ -Force
.\Sysmon\Sysmon64.exe -accepteula -i .\sysmon-config-master\sysmonconfig-export.xml
```

To update only the configuration:
```powershell
.\Sysmon\Sysmon64.exe -c .\sysmon-config-master\sysmonconfig-export.xml
```

## Wazuh integration
Test the manager port first:
```powershell
Test-NetConnection IP_DO_SERVIDOR -Port 1514
```
(`IP_DO_SERVIDOR` is a placeholder for the server IP.)

Add this inside `<ossec_config>` in the agent's `ossec.conf` (`C:\Program Files (x86)\ossec-agent\ossec.conf`):
```xml
<localfile>
  <location>Microsoft-Windows-Sysmon/Operational</location>
  <log_format>eventchannel</log_format>
</localfile>
```

Restart the service and check the log:
```powershell
Restart-Service -Name WazuhSvc
Get-Content "C:\Program Files (x86)\ossec-agent\ossec.log" -Tail 20
```

## Problems found
- The `.zip` opened as a folder and `cd` failed. Fix: extract with `Expand-Archive`.
- The `<localfile>` block outside `<ossec_config>` was not loaded. Fix: move it inside and check `ossec.log`.
- The agent was disconnected at first (errors 1216 and 1208 in the log). It connected after the fix.
- Discover returned no results because of an old time range. Fix: use a recent range.
- XML pasted into PowerShell as if it were commands produces harmless errors.
- A connectivity test with a placeholder is useless. Use the server's real IP.

## Security baseline (SCA, CIS Windows 11 v3.0.0)
- Score: 24%
- 482 checks: 114 passed, 359 failed, 9 invalid
- Next step: fix the highest-impact items first.
