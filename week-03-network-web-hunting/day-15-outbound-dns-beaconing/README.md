# Lab 15: Outbound Network & DNS Beaconing Detection (Sysmon EventCode=3 / EventCode=22)

## 1. Objective
Audit Sysmon network connection (`EventCode=3`) and DNS query (`EventCode=22`) telemetry coverage, map DNS lookups to calling processes, and analyze outbound connection cadence/jitter for beaconing indicators mapped to **MITRE ATT&CK T1071** and **T1568**.

---
## 2. Step 1: Sysmon Network (`EventCode=3`) & DNS (`EventCode=22`) Coverage

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode IN (3, 22)
| stats count earliest(_time) as first_seen latest(_time) as last_seen by EventCode
| convert ctime(first_seen) ctime(last_seen)
| sort EventCode
```

* **Findings (6,834 Total Events Across Last 7 Days):** Observed `30` `EventCode=3` (`NetworkConnect`) events (`12/07/2026 07:30:46.396` to `12/13/2026 23:58:52.361`) and `6,804` `EventCode=22` (`DNSEvent`) events (`12/07/2026 03:17:57.802` to `12/14/2026 03:02:22.429`).

---

## 3. Step 2: DNS Queries by Process (`EventCode=22`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=22
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "QueryName:\s+(?<dns_query>[^\r\n<]+)"
| rex field=_raw "QueryResults:\s+(?<dns_results>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval domain=coalesce(QueryName, dns_query)
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(domain) as queried_domains by image_path
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (6,808 Events Across 62 Process Paths):** Top DNS callers included `C:\Program Files\Google\Chrome\Application\chrome.exe` (`5,512` events), `C:\Program Files\Microsoft OneDrive\OneDrive.exe` (`95`), `C:\Program Files\Microsoft Office\root\Office16\SDXHelper.exe` (`61`), `gamingservices.exe` (`61` and `54` across versions), Lenovo Vantage components (`55` and `45`), `spoolsvworker.exe` (`47`), `expressvpn-service.exe` (`41`), `OfficeC2RClient.exe` (`36`), and `taskhostw.exe` (`35`).

---

## 4. Step 3: Outbound Connections & Beacon Cadence (`EventCode=3`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=3
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "Initiated:\s+(?<is_initiated>[^\r\n<]+)"
| rex field=_raw "DestinationIp:\s+(?<dst_ip>[^\r\n<]+)"
| rex field=_raw "DestinationPort:\s+(?<dst_port>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval initiated=lower(coalesce(Initiated, is_initiated))
| eval dest_ip=coalesce(DestinationIp, dst_ip)
| eval dest_port=coalesce(DestinationPort, dst_port)
| where initiated="true"
| sort 0 image_path dest_ip dest_port _time
| streamstats current=f last(_time) as prev_time by image_path dest_ip dest_port
| eval interval_sec=_time - prev_time
| stats count earliest(_time) as first_seen latest(_time) as last_seen avg(interval_sec) as avg_interval_sec stdev(interval_sec) as jitter_sec by image_path dest_ip dest_port
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (30 Events Across 19 Combinations):** Sanitized outbound connections (`Initiated=true`) included `C:\Users\<USER>\AppData\Roaming\Zoom\bin\Zoom.exe` (`170.114.52.5:443`, `6` events; `170.114.45.1:443`, `1`), Lenovo Service Bridge binaries (`LSBUpdater.exe` and `LSB.exe` to `2.17.169.13:443`, `2.22.197.23:443`, `2.22.193.26:443`, `2.16.177.65:443`, and `23.11.41.157:80`), Ollama binaries (`ollama.exe` and `ollama app.exe` to `34.36.133.15:443`, `185.199.109.133:443`, and `20.87.245.0:443`), `rundll32.exe` (`20.42.179.192:443`, `20.42.179.204:443`, `40.84.97.4:443`), `msiexec.exe` (`162.159.142.9:80`, `2.22.193.236:80`, `23.11.41.157:80`), and `C:\Windows\SysWOW64\WindowsPowerShell\v1.0\powershell.exe` (`162.159.142.9:80`, `1` event). Low counts across the 7-day window showed no sustained high-frequency beacon loop.

---

## 5. Next Steps
* **Next Step (Lab 16):** Perform HTTP traffic baseline and User-Agent profiling to identify anomalous or non-browser web clients.
