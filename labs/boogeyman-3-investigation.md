# 🛡️ Boogeyman 3 — Windows Incident Investigation

## 📝 Lab Overview

Investigated an attack across Windows workstations and an Active Directory domain using **Kibana, Sysmon and PowerShell logs** in the TryHackMe Boogeyman 3 room.

The investigation followed privilege escalation, credential access, lateral movement, DCSync and attempted ransomware execution. My focus was understanding the attacker's decisions and supporting each finding with log evidence.

| Area | Details |
|---|---|
| Platform | TryHackMe — Boogeyman 3 |
| Tools | Kibana Discover, KQL, Sysmon, PowerShell logging |
| First compromised workstation | `WKSTN-0051` |
| Lateral movement target | `WKSTN-1327` |
| Domain controller | `DC01.quicklogistics.org` |
| Domain | `quicklogistics.org` |

> This report covers a simulated training environment. Commands are discussed as investigation evidence. Potentially malicious network indicators are defanged.

## 🔍 Investigation Findings

### 1. Discovery and UAC Bypass

On `WKSTN-0051`, the attacker ran commands to inspect the current identity, privileges, local users and administrator membership:

```text
whoami /all
net users
net localgroup administrators
whoami /groups
```

These commands helped establish what access was available before attempting privilege escalation.

At **23:54:49 on 29 August 2023**, `fodhelper.exe` launched PowerShell with **High integrity**, consistent with the UAC bypass described in the room.

| Process | PID | Parent |
|---|---|---|
| `fodhelper.exe` | 5180 | `rundll32.exe` |
| `powershell.exe` | 7116 | `fodhelper.exe` |
| Second `powershell.exe` | 6160 | PowerShell PID 7116 |

The first PowerShell command attempted to read an encoded payload from the current user's Registry and pass it to another PowerShell instance. The subsequent elevated process and its encoded command extended the execution chain. The decoded payload contained download, decryption and execution logic associated with the C2 infrastructure.

**Analyst takeaway:** administrator group membership and elevated execution are different. The process integrity level helps establish the execution context; the full bypass mechanism requires Registry and process correlation.

### 2. Credential Access and Pass-the-Hash

PowerShell logging recorded a download of the Mimikatz release archive, saved as `mimi.zip`. Subsequent activity included:

| Observed instruction | Purpose |
|---|---|
| `privilege::debug` | Attempt to enable the debug privilege |
| `sekurlsa::logonpasswords` | Attempt to extract authentication material from LSASS memory |
| `sekurlsa::pth` | Reuse an NTLM hash for authentication |

At **00:13:37 on 30 August**, Mimikatz was launched with Pass-the-Hash arguments for the domain account `itadmin` and created PowerShell PID **5972**.

**Analyst takeaway:** credential extraction and credential reuse are separate actions. An account hash supplied in command arguments is different from the executable hashes recorded by Sysmon.

### 3. Share Discovery and Script Access

The attacker used PowerView's `Invoke-ShareFinder` to enumerate accessible shares. At **00:19:53**, a PowerShell script block recorded:

```powershell
cat FileSystem::\\WKSTN-1327.quicklogistics.org\ITFiles\IT_Automation.ps1
```

| Element | Interpretation |
|---|---|
| `cat` | Alias of `Get-Content`, used to read a file |
| `FileSystem::` | Explicitly selects the PowerShell filesystem provider |
| `\\WKSTN-1327.quicklogistics.org\ITFiles` | Remote host and share |
| `IT_Automation.ps1` | Script targeted for reading |

The next activity used the domain account **`allan.smith`**, with a plaintext password embedded in a PowerShell credential-construction command. This fits the room's progression from script access to newly discovered credentials. The file-read event itself does not contain the returned script contents.

### 4. Lateral Movement to WKSTN-1327

At **00:20:57**, the attacker prepared a `PSCredential` object for `QUICKLOGISTICS\allan.smith` and used `Invoke-Command` to request `whoami` on `WKSTN-1327`.

At **00:21:52**, a further command targeted the same workstation with an encoded PowerShell payload. A similar command appeared again at **01:40:37**.

| Machine | Role in the investigation |
|---|---|
| `WKSTN-0051` | Origin of the observed lateral movement commands |
| `WKSTN-1327` | Destination workstation |
| `wsmprovhost.exe` | Parent process associated with remote PowerShell execution on the destination |

The investigation identified subsequent Mimikatz activity on the second workstation and reuse of an **`administrator`** credential hash.

**Analyst takeaway:** correlate the source command with destination process creation, timestamps, command arguments and parent processes. A remote execution request on the source alone does not establish success.

### 5. Domain Credential Access with DCSync

DCSync abuses Active Directory replication permissions to request authentication material. It differs from extracting credentials from a workstation's LSASS memory.

The logs contained DCSync commands targeting the following accounts:

| Time, 30 August 2023 | Target account | Observation |
|---|---|---|
| 01:35:15 | `administrator` | Script block on `WKSTN-1327` requested DCSync |
| 01:47:57 | `backupda` | Mimikatz process creation included a DCSync request |
| 01:48:04 | `administrator` | Another Mimikatz process creation included a DCSync request |

In the **01:47:57** process event, `User: QUICKLOGISTICS\Administrator` identified the executing identity, while `/user:backupda` identified the requested account.

**Analyst takeaway:** the process user and the account targeted by a tool can be different. Command logging demonstrates the request; successful extraction needs output or additional corroboration.

### 6. Attempted Ransomware Download and Execution

At **01:56:05**, a PowerShell script block combined a download request with an instruction to execute the resulting `ransomboogey.exe` file. At **01:56:40**, another command used an explicit destination under `C:\Users\itadmin\`.

| Evidence | Value |
|---|---|
| Download source, defanged | `hxxp://ff[.]sillytechninja[.]io/ransomboogey.exe` |
| Download method | `iwr`, alias of `Invoke-WebRequest` |
| Output filename | `ransomboogey.exe` |
| Explicit destination in later command | `C:\Users\itadmin\ransomboogey.exe` |
| Next instruction | Attempt to launch the downloaded executable |

The instructions were separated by `;`, which does not make execution of the second instruction conditional on the first instruction succeeding.

**Evidence limit:** the reviewed script blocks document download and execution attempts. They do not independently prove successful file download, process creation or encryption. Relevant follow-up evidence would include file creation, process creation and file modification activity.

## 🧰 Useful Investigation Queries

The queries below use **Kibana Query Language**, with the lab time range set to **29–31 August 2023**. Event IDs should be interpreted together with their provider.

| Event | Meaning in this investigation |
|---|---|
| Sysmon 1 | Process creation |
| Sysmon 11 | File creation |
| Sysmon 22 | DNS query |
| PowerShell 4104 | Script block text |

**Inspect process creation on the second workstation:**

```kql
host.hostname: "WKSTN-1327" and event.provider: "Microsoft-Windows-Sysmon" and event.code: "1"
```

**Follow a known process and its direct children on the first workstation:**

```kql
host.hostname: "WKSTN-0051" and (
  process.pid: 6160 or
  winlog.process.pid: 6160 or
  process.parent.pid: 6160
)
```

`winlog.process.pid` identifies the process associated with the event provider and needs provider-specific interpretation. PID searches should be constrained by host and time because Windows can reuse PIDs; use process GUIDs where available.

**Find Mimikatz references on the destination workstation:**

```kql
host.hostname: "WKSTN-1327" and (
  message: *mimikatz* or process.command_line: *mimikatz*
)
```

**Find DCSync references across hosts:**

```kql
message: *dcsync* or process.command_line: *dcsync*
```

**Find possible PowerShell downloads:**

```kql
event.code: "4104" and (
  message: "Invoke-WebRequest" or
  message: "iwr" or
  message: "DownloadFile" or
  message: "DownloadString"
)
```

Search matches require inspection: imported PowerView code can contain examples and comments that were not commands issued by the attacker. Restricting to single-part script blocks helped reduce noise, but is a triage shortcut that can also exclude relevant scripts.

## 🚩 Selected Network Indicators

| Indicator, defanged | Observed role |
|---|---|
| `cdn[.]bananapeelparty[.]net` | C2 domain associated with the PowerShell payload |
| `165.232.170[.]151` | Address returned by DNS for that C2 domain |
| `ff[.]sillytechninja[.]io` | Host used in the ransomware download commands |

GitHub domains also appeared during tool retrieval. Their presence alone does not establish malicious activity; the requested resource and surrounding execution context matter.

## 💡 Key Lessons Learned

- Build an attack timeline by correlating host, time, user, command and process ancestry.
- Distinguish discovery, credential extraction and credential reuse before choosing search terms.
- Read the full command: `/user:` can identify a target account rather than the process owner.
- Treat embedded passwords and NTLM hashes as authentication material; executable hashes serve a different purpose.
- Avoid assuming that a hostname must contain a particular word. Follow the actual remote execution destination.
- Separate an observed command, a process launch and a confirmed outcome. Each requires different evidence.

This room strengthened my ability to move from finding isolated indicators to explaining an attack chain and the limits of the available evidence.

---

**Author:** [Mirko Bracciante](https://github.com/Mirciuz)  
**Portfolio:** [SOC-Analyst-Labs](https://github.com/Mirciuz/SOC-Analyst-Labs)  
**Training profile:** [mirciuz14 on TryHackMe](https://tryhackme.com/p/mirciuz14)
