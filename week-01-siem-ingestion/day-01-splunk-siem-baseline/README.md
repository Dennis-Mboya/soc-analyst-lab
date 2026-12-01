# Lab 01: Splunk Enterprise 10.6.2.5 Setup & Internal Telemetry Baseline

## 1. Objective
Deploy and validate an on-premises **Splunk Enterprise 10.6.2.5** Security Information and Event Management (SIEM) server on Kali Linux, establish an isolated VirtualBox Host-Only network (`192.168.56.0/24`) for future endpoint log forwarding, and verify internal SIEM telemetry (`_internal`) using Search Processing Language (SPL).

---

## 2. Lab Topology

```mermaid
flowchart LR
    subgraph Host["Windows 11 Host (16 GB RAM)"]
        EP["Endpoint Telemetry<br/>(Planned Universal Forwarder)"]
        VBOX["Oracle VirtualBox<br/>Host-Only: 192.168.56.x"]
    end

    subgraph SIEM["Kali Linux SIEM VM (2 vCPU, ~3.8 GiB RAM)"]
        NIC1["eth0: NAT (10.0.2.15/24)<br/>Package Retrieval"]
        NIC2["eth1: Host-Only (192.168.56.101/24)<br/>Isolated Lab Network"]
        SPLUNK["Splunk Enterprise 10.6.2.5<br/>splunkd + Splunk Web (:8000)"]
        INT["Internal Logs (_internal)<br/>splunkd, splunkd_access, sidecar"]
        SEARCH["Search & Reporting<br/>Field Extraction & stats"]
    end

    EP -. "Planned Log Forwarding" .-> NIC2
    NIC2 --> SPLUNK
    NIC1 --> SPLUNK
    INT --> SPLUNK
    SPLUNK --> SEARCH
```

---

## 3. Environment & Network Configuration
* **SIEM Operating System:** Kali Linux VM (`2 vCPU`, `3.8 GiB RAM`)
* **SIEM Software:** Splunk Enterprise `10.6.2.5` (`.deb` package installation under `/opt/splunk`)
* **Network Segmentation:**
  * `eth0` (`10.0.2.15/24` - NAT): Internet access for package updates and software downloads.
  * `eth1` (`192.168.56.101/24` - Host-Only): Isolated lab management and log-ingestion subnet shared with the Windows 11 host (`192.168.56.x`).
* **Service Ports:**
  * `8000/tcp`: Splunk Web UI (`http://192.168.56.101:8000`)
  * `8089/tcp`: Splunk Management REST API (`splunkd`)

---

## 4. Deployment & Service Verification

### Installation & Boot-Start Enablement
```bash
sudo dpkg -i splunk-10.6.2.5-linux-amd64.deb
sudo /opt/splunk/bin/splunk start --accept-license
sudo /opt/splunk/bin/splunk enable boot-start -user splunk
```

### Runtime & Port Health Checks
```bash
sudo /opt/splunk/bin/splunk status
sudo ss -tulpn | grep -E '8000|8089'
```
* **Observed State:** Both `splunkd` and `splunkweb` active; TCP listeners confirmed on `:8000` and `:8089`.

---

## 5. Internal Telemetry Baseline (SPL)

### 5.1 Index & Sourcetype Inventory
Verify active internal event volume across Splunk's built-in `_internal` index:
```spl
index=_internal earliest=-24h
| stats count by sourcetype
| sort - count
```
* **Key Sourcetypes Observed:** `splunkd`, `splunkd_access`, `splunk_web_access`, `metrics`, and `splunkd_ui_access`.

### 5.2 Splunk Web Access & Authentication Audit
Inspect web interface HTTP requests and status codes during initial baseline testing:
```spl
index=_internal sourcetype=splunk_web_access earliest=-24h
| table _time clientip user method uri status
| head 20
```

### 5.3 Daemon Error & Warning Triage
Check `splunkd` operational logs for startup warnings or indexing bottlenecks:
```spl
index=_internal sourcetype=splunkd log_level IN ("WARN", "ERROR") earliest=-24h
| stats count by log_level component
| sort - count
```

---

## 6. Key Findings & Next Steps
* **Baseline Stability:** Splunk Enterprise `10.6.2.5` operates reliably within `3.8 GiB RAM` on Kali Linux with zero critical indexing errors in `_internal`.
* **Network Readiness:** Host-Only interface `192.168.56.101` is reachable from the Windows 11 host and isolated from external network traffic.
* **Next Step (Lab 02):** Enable Splunk receiving on `9997/tcp` and deploy the Splunk Universal Forwarder on the Windows 11 endpoint host.
