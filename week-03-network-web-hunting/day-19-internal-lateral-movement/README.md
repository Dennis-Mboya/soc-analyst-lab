# Lab 19: Internal Lateral Movement & East-West Port Checks

## 1. Objective
Hunt east-west network connections (Sysmon `EventCode=3`), Windows network/RDP and explicit credential logons (`EventCode=4624` / `4648`), and Linux SSH/remote session telemetry, mapped to **MITRE ATT&CK T1021 (Remote Services)** and **T1046 (Network Service Discovery)**.

---

## 2. Phase 3 Lab Tracking Table

| Lab | Title | Status | Report |
| :--- | :--- | :--- | :--- |
| 15 | Outbound Network & DNS Beaconing Detection (Sysmon 3 / 22) | Completed | [View Lab](week-03-network-web-hunting/day-15-outbound-dns-beaconing/README.md) |
| 16 | HTTP Traffic Baseline & User-Agent Profiling | Completed | [View Lab](week-03-network-web-hunting/day-16-http-baseline-user-agent/README.md) |
| 17 | Web Vulnerability Scanner & Recon Detection | Completed | [View Lab](week-03-network-web-hunting/day-17-web-scanner-recon-detection/README.md) |
| 18 | SQL Injection & XSS Payload Hunting in Web Logs | Completed | [View Lab](week-03-network-web-hunting/day-18-sqli-xss-payload-hunting/README.md) |
| 19 | Internal Lateral Movement & East-West Port Checks | Completed | [View Lab](week-03-network-web-hunting/day-19-internal-lateral-movement/README.md) |
| 20 | Threat-Intel & Asset Lookup Enrichment (`lookup` / `inputlookup`) | Planned | Pending |
| 21 | Phase 3 Network & Web Threat Hunting Dashboard | Planned | Pending |

---

## 3. Step 1: East-West Network Connections (Sysmon `EventCode=3`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "SourceIp:\s+(?<src_ip>[^\r\n<]+)"
| rex field=_raw "DestinationIp:\s+(?<dst_ip>[^\r\n<]+)"
| rex field=_raw "DestinationPort:\s+(?<dst_port>\d+)"
| eval image_path=coalesce(Image, proc_image, "unknown")
| eval src_ip=coalesce(SourceIp, src_ip, "n/a")
| eval dst_ip=coalesce(DestinationIp, dst_ip, "n/a")
| eval dst_port=coalesce(DestinationPort, dst_port, "n/a")
| eval is_rfc1918_dst=if(match(dst_ip, "^(10\.|192\.168\.|172\.(1[6-9]|2[0-9]|3[0-1])\.)"), "yes", "no")
| eval lateral_port=if(dst_port IN ("22","59","135","139","445","3389","5985","5986"), "yes", "no")
| where is_rfc1918_dst="yes" OR lateral_port="yes"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(image_path) as processes by src_ip dst_ip dst_port is_rfc1918_dst lateral_port
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (1 Event Across Last 7 Days):** Observed `1` RDP (`3389/tcp`) connection from sanitized overlay address `100.123.2.65` to `100.115.15.91` at `12/18/2026 05:39:30.889` (`is_rfc1918_dst=no`, `lateral_port=yes`). Addresses in `100.64.0.0/10` (CGNAT / overlay VPN space) are non-RFC1918 and should be baselined as expected remote-access paths rather than local `192.168.56.x` east-west scans.

---

## 4. Step 2: Network, RDP & Explicit Credential Logons (`4624` / `4648`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode IN (4624, 4648)
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Account Name|TargetUserName):\s+(?<acct>[^\r\n<]+)"
| rex field=_raw "(?:Logon Type):\s+(?<logon_type>\d+)"
| rex field=_raw "(?:Source Network Address|IpAddress):\s+(?<src_addr>[^\r\n<]+)"
| where EventCode=4648 OR logon_type IN ("3","10")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(src_addr) as src_addrs by endpoint EventCode logon_type acct
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (48 Events Evaluated, 1 Displayed Row):** Correlated `windows-endpoint` `EventCode=4624` (`logon_type=3`, `acct=-`, `src_addrs=100.123.2.65`) at `12/18/2026 05:39:31.853`, aligning with the Step 1 RDP/overlay session.

---

## 5. Step 3: Linux SSH & Remote Access Telemetry

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| search "sshd" OR "Accepted " OR "Failed password" OR "Invalid user" OR "pam_unix" OR "session opened"
| rex field=_raw "(?<ip_addr>\b(?:\d{1,3}\.){3}\d{1,3}\b)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(ip_addr) as ips values(_raw) as sample_events by sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` SSH/PAM session entries in `linux_secure` or `syslog` between `12/11/2026` and `12/18/2026`, reflecting the earlier static Linux log export gap.

---

## 6. Next Steps
* **Next Step (Lab 20):** Build threat-intel and asset lookup enrichment (`lookup` / `inputlookup`) to map IPs, hosts, and lateral-movement indicators to criticality tiers.