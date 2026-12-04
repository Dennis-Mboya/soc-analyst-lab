# Lab 04: Sysmon Deployment & Operational Telemetry Forwarding

## 1. Objective
Deploy Microsoft Sysmon v15.22 with a baseline configuration XML (`sysmonconfig-export.xml`) on the Windows 11 endpoint host (`192.168.56.1`), resolve channel-read permissions for the Splunk Universal Forwarder (`10.6.2.5`), and validate `Microsoft-Windows-Sysmon/Operational` telemetry ingestion into `index=main` on Splunk Enterprise (`192.168.56.101`).

---

## 2. Sysmon & Universal Forwarder Pipeline

```mermaid
flowchart LR
    subgraph WinHost["Windows 11 Endpoint (192.168.56.1)"]
        SYS["Sysmon v15.22 (Sysmon64 / SysmonDrv)<br/>sysmonconfig-export.xml (Schema 4.50)"]
        CHAN["Microsoft-Windows-Sysmon/Operational"]
        UF["Splunk Universal Forwarder<br/>Running as LocalSystem"]
        SYS --> CHAN --> UF
    end

    subgraph SIEM["Kali Linux SIEM VM (192.168.56.101)"]
        RCV["Splunk Receiver (9997/tcp)"]
        IDX["index=main<br/>source=WinEventLog:Microsoft-Windows-Sysmon/Operational"]
        RCV --> IDX
    end

    UF -- "Forwarded Sysmon Telemetry (9997/tcp)" --> RCV
```

---

## 3. Installation, `inputs.conf` & Permission Fix

### Sysmon Deployment & Forwarder Input
Staged Sysmon v15.22 (schema `4.91`) and `sysmonconfig-export.xml` (schema `4.50`) in `C:\Tools\Sysmon\`, verified `Sysmon64` is running, and configured `C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf`:

```ini
[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = main
```

### Root Cause & Resolution (`errorCode=5`)
* **Symptom:** `Security`, `Application`, and `System` events forwarded over `9997/tcp`, while Sysmon events were missing and `splunkd.log` reported `WinEventLogChannel::init: Init failed, unable to subscribe to Windows Event Log channel 'Microsoft-Windows-Sysmon/Operational': errorCode=5` (`ERROR_ACCESS_DENIED`).
* **Cause:** `SplunkForwarder` ran under `NT SERVICE\SplunkForwarder` and could not subscribe to the `Microsoft-Windows-Sysmon/Operational` channel.
* **Troubleshooting & Fix:** Adding `NT SERVICE\SplunkForwarder` to **Event Log Readers** did not clear `errorCode=5` on the active service context, so `SplunkForwarder` was reconfigured to run as `LocalSystem` and restarted:

```powershell
sc.exe config SplunkForwarder obj= "LocalSystem"
Stop-Service -Name SplunkForwarder -Force
Start-Sleep -Seconds 2
Start-Service -Name SplunkForwarder
```

---

## 4. Splunk SPL Validation

```spl
index=main source="WinEventLog:Microsoft-Windows-Sysmon/Operational"
| stats count by EventCode
| sort - count
```

### Observed Sysmon Event Codes (385 Events)

| EventCode | Count | Telemetry Category | SOC Detection Value |
| :---: | :---: | :--- | :--- |
| `1` | `305` | Process creation | Command lines, process GUIDs, file hashes, and parent-child chains |
| `22` | `48` | DNS query | Domain lookups, C2/beaconing resolutions, and tunneling indicators |
| `11` | `28` | File creation | File drops in temp, staging, startup, or user profile paths |
| `13` | `2` | Registry value set | Run-key persistence, service configuration, and policy tampering |
| `3` | `1` | Network connection | Outbound TCP/UDP connections, destination IPs, and ports |
| `5` | `1` | Process terminated | Short-lived execution lifecycles and process exit tracking |

---

## 5. Key Findings & Next Steps
* **Channel Subscription Resolved:** Switching `SplunkForwarder` to `LocalSystem` eliminated `errorCode=5` and enabled full ingestion of `Microsoft-Windows-Sysmon/Operational` into `index=main`.
* **Next Step (Lab 05):** Ingest Linux endpoint syslog and authentication logs (`Linux Endpoint Syslog & Authentication Log Ingestion`) into Splunk and validate authentication telemetry.

