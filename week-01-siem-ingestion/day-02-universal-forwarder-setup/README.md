# Lab 02: Splunk Receiving (9997) & Windows Universal Forwarder Setup

## 1. Objective
Configure Splunk Enterprise `10.6.2.5` on the Kali Linux SIEM VM to receive forwarded logs over TCP port `9997`, resolve service ownership/permission issues under `/opt/splunk`, deploy the Splunk Universal Forwarder on the Windows endpoint, and verify active TCP ingestion via Search Processing Language (SPL).

---

## 2. Lab Topology & Data Flow

```mermaid
flowchart LR
    subgraph Host["Windows Endpoint Host"]
        UF["Splunk Universal Forwarder (10.6.2.5)<br/>Host-Only IP: 192.168.56.1"]
    end

    subgraph SIEM["Kali Linux SIEM VM (192.168.56.101)"]
        RCV["splunkd TCP Receiver<br/>Port 9997/tcp (LISTEN)"]
        IDX["Splunk Enterprise 10.6.2.5<br/>_internal Index & Web UI (:8000)"]
    end

    UF -- "Forwarded Logs (9997/tcp)" --> RCV
    RCV --> IDX
```

---

## 3. Receiver Configuration & Permission Resolution (Kali Linux)

### Enable Receiving & Start Splunk as `splunk` User
```bash
sudo /opt/splunk/bin/splunk enable listen 9997
sudo chown -R splunk:splunk /opt/splunk
sudo -u splunk /opt/splunk/bin/splunk start
sudo -u splunk /opt/splunk/bin/splunk status
sudo ss -tulpn | grep -E '9997|8000'
```
* **Observed State:** Running Splunk directly as `root` without `--run-as-root` is deprecated in Splunk `10.6.2.5`, and prior root invocations left ownership issues on `/opt/splunk`. Reassigning ownership to `splunk:splunk` and starting as `splunk` resolved the errors and confirmed `0.0.0.0:8000` and `0.0.0.0:9997` in `LISTEN` state.

---

## 4. Universal Forwarder Deployment (Windows Endpoint)
* **Forwarder Version:** Splunk Universal Forwarder `10.6.2.5` (`Windows`)
* **Deployment Server:** Left blank (direct indexer forwarding used)
* **Receiving Indexer:** `192.168.56.101` on port `9997`
* **Endpoint Host-Only Source IP:** `192.168.56.1` (sanitized host identifier `win-endpoint-01` in public documentation)

---

## 5. Ingestion Verification (SPL)

### Verify Active TCP Forwarder Connections
```spl
index=_internal source=*metrics.log group=tcpin_connections
| table _time hostname sourceIp version os
```
* **Observed Result:** Confirmed active `tcpin_connections` events arriving from `192.168.56.1` running Universal Forwarder `10.6.2.5` on `Windows`.

---

## 6. Key Findings & Next Steps
* **End-to-End Transport Validated:** Port `9997/tcp` accepts incoming forwarder connections on the Host-Only subnet (`192.168.56.0/24`) and logs active connection telemetry into `_internal`.
* **Next Step (Lab 03):** Configure Windows event log / security telemetry inputs on the Universal Forwarder and verify searchable endpoint events in Splunk.
