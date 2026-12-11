# SOC Analyst Labs | Mirko Bracciante

**Security Operations · Incident Response · Threat Hunting · Digital Forensics**

## About this portfolio

A collection of hands-on cybersecurity lab reports and investigation notes focused on Security Operations. This portfolio documents my practical learning in alert triage, log correlation, incident investigation, endpoint threat detection and network forensics.

My objective is to develop the technical and analytical skills required for a SOC Analyst role through practical security simulations and evidence-based investigations.

## Training and achievements

| Achievement | Status |
| --- | --- |
| TryHackMe — SOC Level 1 Learning Path | Completed · November 2026 |
| TryHackMe global ranking | Top 2% (last reported) |
| CompTIA Security+ | In preparation |

[View my TryHackMe profile](https://tryhackme.com/p/mirciuz14)

## SOC Analyst Interview Labs

Tier 1 scenarios I use to practise for SOC interviews. Each lab includes synthetic logs, runnable KQL and a sample handoff to Tier 2.

- [Suspicious Sign-in Triage with KQL](labs/suspicious-sign-ins-kql.md) · Identify suspicious sign-in patterns and reconstruct the timeline.
- [Phishing Triage with KQL](labs/phishing-triage-kql.md) · Correlate email deliveries and link clicks, then assess whether to escalate.

## Featured investigations

| Investigation | Focus | Tools |
| --- | --- | --- |
| [Boogeyman 1 — Phishing to DNS Exfiltration](labs/boogeyman-1-incident-investigation.md) | Phishing, C2 and DNS exfiltration | Thunderbird, lnkparse, jq, TShark, Wireshark |
| [Boogeyman 2 — Phishing and Memory Forensics](labs/boogeyman-2-investigation.md) | Malicious VBA, process analysis and memory forensics | olevba, Volatility 3, Python, strings |
| [Boogeyman 3 — Windows Incident Investigation](labs/boogeyman-3-investigation.md) | Privilege escalation, credential access and lateral movement | Kibana, KQL, Sysmon, PowerShell logs |
| [Tempest — Windows Compromise](labs/tempest-investigation.md) | Endpoint and network evidence correlation | Sysmon, EvtxECmd, Timeline Explorer, Wireshark, Brim, CyberChef |
| [Shadow Trace](labs/shadow-trace.md) | Evidence gathering, timeline analysis and incident response | SIEM, CLI utilities |

## Technical toolkit

| Category | Tools and technologies |
| --- | --- |
| SIEM and log analysis | Splunk, ELK Stack, Kibana, KQL |
| Network analysis | Wireshark, tcpdump, TShark, Zeek, Brim |
| Endpoint analysis | Windows Event Logs, Sysmon, PowerShell logs |
| Digital forensics | Volatility 3, EvtxECmd, Timeline Explorer |
| Artefact analysis | olevba, lnkparse, CyberChef, Thunderbird, Python, Linux CLI |
| Security frameworks | MITRE ATT&CK, Cyber Kill Chain |

## Lab index

### Incident response and digital forensics

- [Boogeyman 1](labs/boogeyman-1-incident-investigation.md)
- [Boogeyman 2](labs/boogeyman-2-investigation.md)
- [Boogeyman 3](labs/boogeyman-3-investigation.md)
- [Tempest](labs/tempest-investigation.md)
- [Shadow Trace](labs/shadow-trace.md)

### SIEM and alert triage

- [Alert Triage with Splunk](labs/alert-triage-with-splunk.md)
- [Benign — Splunk Investigation](labs/benign-splunk-investigation.md)
- [Incident Handling with Splunk](labs/incident-handling-with-splunk.md)
- [Log Analysis with SIEM](labs/log-analysis-with-siem.md)
- [Splunk Investigation](labs/splunk-investigation%281%29.md)

### Network analysis and threat hunting

- [Brim — Network Threat Hunting](labs/brim-network-threat-hunting.md)
- [TShark — The Basics](labs/tshark-the-basics.md)
- [Zeek — Network Traffic Analysis and Detection](labs/zeek-network-traffic-analysis.md)

### Endpoint threat detection

- [Windows Internals](labs/windows-internals.md)
- [Windows Threat Detection 1](labs/windows-threat-detection-1.md)
- [Windows Threat Detection 2](labs/Windows%20Threat%20Detection%202.md)
- [Windows Threat Detection 3](labs/Windows%20Threat%20Detection%20.md)
- [Linux Threat Detection 1](labs/linux-threat-detection-1.md)
- [Linux Threat Detection 2](labs/linux-threat-detection-2.md)
- [Linux Threat Detection 3](labs/linux-threat-detection-3.md)

### Cyber threat intelligence

- [Introduction to Threat Intelligence](labs/intro-to-threat-intel.md)
- [File and Hash Threat Intelligence](labs/file-and-hash-threat-intel.md)
- [IP and Domain Threat Intelligence](labs/ip-and-domain-threat-intel.md)

## Professional development

- Continuing hands-on cybersecurity training through TryHackMe.
- Developing practical skills for a career in cyber defence.

## Scope

These reports document educational lab investigations and simulated security incidents, rather than production incident response experience.

## Connect

[LinkedIn — Mirko Bracciante](https://www.linkedin.com/in/mirko-bracciante-33584a315/) | [GitHub — Mirciuz](https://github.com/Mirciuz)
