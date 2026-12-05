# Lab 05: Linux Endpoint Syslog & Authentication Log Ingestion

## 1. Objective
Configure Splunk Enterprise `10.6.2.5` on the Kali Linux SIEM/endpoint VM (`192.168.56.101`) to collect Linux authentication and system telemetry (`/var/log/linux_auth.log` and `/var/log/linux_syslog.log`) into `index=main`, and validate indexed events via Search Processing Language (SPL).

---

## 2. Linux Log Ingestion Pipeline

```mermaid
flowchart LR
    subgraph Kali["Kali Linux Endpoint & SIEM VM (192.168.56.101)"]
        JRNL["systemd-journald<br/>(auth / sudo / ssh / system)"]
        LOGS["/var/log/linux_auth.log (linux_secure)<br/>/var/log/linux_syslog.log (syslog)"]
        SPL["Splunk Enterprise 10.6.2.5<br/>Monitor Inputs -> index=main"]
        JRNL --> LOGS --> SPL
    end
```

---

## 3. Environment & Monitor Configuration

### Journald Export & Monitor Inputs
Because `rsyslog` was not pre-installed and had unmet package dependencies in the lab environment, authentication and system logs were exported from `systemd-journald` to `/var/log/linux_auth.log` and `/var/log/linux_syslog.log` and registered as Splunk monitor inputs:

```bash
sudo journalctl -u ssh -u sudo -u systemd-logind --no-pager -n 200 > /tmp/linux_auth.log
sudo journalctl --no-pager -n 300 > /tmp/linux_syslog.log
sudo cp /tmp/linux_auth.log /tmp/linux_syslog.log /var/log/
sudo /opt/splunk/bin/splunk add monitor /var/log/linux_auth.log -index main -sourcetype linux_secure
sudo /opt/splunk/bin/splunk add monitor /var/log/linux_syslog.log -index main -sourcetype syslog
```

---

## 4. SPL Validation

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| stats count by sourcetype source
| sort - count
```

### Observed Event Distribution (Last 24 Hours — 328 Events Total)

| Sourcetype | Source File | Count | Telemetry Scope |
| :--- | :--- | :---: | :--- |
| `syslog` | `/var/log/linux_syslog.log` | `315` | General Linux system and service journal telemetry |
| `linux_secure` | `/var/log/linux_auth.log` | `13` | Authentication, `sudo`, SSH, and session activity |

---

## 5. Key Findings & Next Steps
* **Linux Auth & Syslog Visibility:** Both `syslog` (`315` events) and `linux_secure` (`13` events) are indexed into `index=main`, providing Linux endpoint telemetry alongside Windows Event Logs and Sysmon.
* **Next Step (Lab 06):** Practice core SPL search commands, field extraction, and statistical aggregation across ingested Windows and Linux telemetry.
