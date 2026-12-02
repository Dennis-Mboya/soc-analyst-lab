# Lab 03: Windows Event Logs (Security, System, Application) Ingestion

## 1. Objective
Configure the Splunk Universal Forwarder (`10.6.2.5`) on the Windows 11 endpoint host to collect native Windows Event Logs (`Application`, `Security`, and `System`) via `inputs.conf`, stream them over TCP port `9997` into the `main` index on Splunk Enterprise, and validate ingested event codes via Search Processing Language (SPL).

---

## 2. Event Log Ingestion Architecture

```mermaid
flowchart LR
    subgraph WinHost["Windows 11 Endpoint (192.168.56.1)"]
        EV["Windows Event Channels<br/>Application | Security | System"]
        UF["Splunk Universal Forwarder<br/>etc/system/local/inputs.conf"]
        EV --> UF
    end

    subgraph SIEM["Kali Linux SIEM VM (192.168.56.101)"]
        RCV["Splunk Receiver (9997/tcp)"]
        IDX["index=main<br/>sourcetype=WinEventLog:*"]
        RCV --> IDX
    end

    UF -- "Forwarded WinEventLog Stream (9997/tcp)" --> RCV
```

---

## 3. Universal Forwarder `inputs.conf` Configuration (Windows Endpoint)

Created `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf` and restarted the `SplunkForwarder` Windows service:

```ini
[WinEventLog://Application]
disabled = 0
index = main

[WinEventLog://Security]
disabled = 0
index = main

[WinEventLog://System]
disabled = 0
index = main
```

### Service Verification (PowerShell)
```powershell
Restart-Service -Name SplunkForwarder
Get-Service SplunkForwarder | Select-Object Name, Status, StartType
```
* **Observed State:** `SplunkForwarder` confirmed in `Running` state with `Automatic` startup type.

---

## 4. SPL Validation & Baseline Telemetry Breakdown

### Query Used
```spl
index=main sourcetype="WinEventLog:*"
| stats count by LogName EventCode
| sort - count
```

### Observed Baseline Event Distribution (15-Minute Window - 409 Events Total)

| Log Channel | Event ID | Count | Security / Operational Significance |
| :--- | :---: | :---: | :--- |
| `Security` | `5379` | 378 | Windows Credential Manager credentials read |
| `Security` | `4624` | 7 | Successful account logon |
| `Security` | `4672` | 6 | Special privileges assigned to new logon |
| `Application` | `16384` | 3 | Software Protection Platform service scheduling |
| `Application` | `16394` | 3 | Offline downlevel migration / licensing state |
| `Security` | `4634` | 3 | Account logoff recorded |
| `Application` | `4` | 2 | Application operational status event |
| `Security` | `4648` | 2 | Logon attempted using explicit credentials |
| `Security` | `4798` | 1 | User local group membership enumerated |
| `System` | `1` | 1 | System time / kernel power state change |
| `System` | `2` | 1 | Kernel / service operational event |
| `System` | `33` | 1 | System service / driver status event |

---

## 5. Key Findings & Next Steps
* **Multi-Channel Coverage Confirmed:** All three core Windows event channels (`Security`, `Application`, and `System`) are actively indexed into `main` under `WinEventLog:*` sourcetypes.
* **SOC Detection Readiness:** Authentication and privilege telemetry (`4624`, `4672`, `4648`, `4798`, `5379`) is live and searchable for downstream brute-force, privilege escalation, and credential-access rules in Phase 2.
* **Next Step (Lab 04):** Deploy Sysmon with a tailored configuration on the Windows endpoint to capture granular process creation (`Event ID 1`), network connections (`Event ID 3`), and registry/LSASS telemetry.
