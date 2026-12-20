[Português](README.md) | **English**

# Wazuh SOC Lab

Local security monitoring lab with Wazuh, Sysmon and VirtualBox. The whole environment runs on an isolated (host-only) network. No VM is exposed to the internet.

## Architecture
- Server: Wazuh 4.14.7 on Ubuntu Server
- Endpoint 1: Ubuntu Server with Wazuh agent
- Endpoint 2: Windows 11 with Wazuh agent and Sysmon
- Network: NAT for outbound access + host-only for communication between the VMs
- Administration: SSH

## Contents
- [Windows endpoint with Sysmon](en/docs/sysmon-windows.md)
- [Investigation 1: a level 9 alert that was a false positive](en/investigations/01-false-positive-sca.md)
- [Phase 2: controlled scenarios](en/docs/phase2-scenarios.md): SSH brute force (T1110), failed Windows logons (T1110) and PowerShell with an encoded command (T1059.001)
- [`evidence/`](evidence/): screenshots used in the investigations (no real IPs, usernames or SIDs)

## What this demonstrates
- Log collection from Linux and Windows
- Alert monitoring and analysis
- Investigation with Sysmon (ParentImage, ProcessGuid, signature)
- Brute force detection on SSH and Windows, using default Wazuh rules
- Detection of PowerShell with an encoded command, with triage by parent process, integrity level and hash
- Rule mapping to MITRE ATT&CK
- Documentation of problems, limitations and fixes

## Status
- Phase 1: complete (agents connected and alerts reaching the dashboard)
- Phase 2: complete (3 controlled scenarios in an isolated environment, with snapshots before and after)
