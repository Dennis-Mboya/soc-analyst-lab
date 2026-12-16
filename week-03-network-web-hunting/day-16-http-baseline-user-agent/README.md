# Lab 16: HTTP Traffic Baseline & User-Agent Profiling

## 1. Objective
Audit available HTTP/web/proxy log sources in Splunk, baseline client `User-Agent` strings, HTTP methods, status codes, and source IPs, and distinguish browser traffic from scripted/CLI or missing-`User-Agent` clients mapped to **MITRE ATT&CK T1071.001** and **T1190**.

---

## 2. Phase 3 Lab Tracking Table

| Lab | Title | Status | Report |
| :--- | :--- | :--- | :--- |
| 15 | Outbound Network & DNS Beaconing Detection (Sysmon 3 / 22) | Completed | [View Lab](week-03-network-web-hunting/day-15-outbound-dns-beaconing/README.md) |
| 16 | HTTP Traffic Baseline & User-Agent Profiling | Completed | [View Lab](week-03-network-web-hunting/day-16-http-baseline-user-agent/README.md) |
| 17 | Web Vulnerability Scanner & Recon Detection | Planned | Pending |
| 18 | SQL Injection & XSS Payload Hunting in Web Logs | Planned | Pending |
| 19 | Internal Lateral Movement & East-West Port Checks | Planned | Pending |
| 20 | Threat-Intel & Asset Lookup Enrichment (`lookup` / `inputlookup`) | Planned | Pending |
| 21 | Phase 3 Network & Web Threat Hunting Dashboard | Planned | Pending |

---

## 3. Step 1: HTTP & Web Log Source Discovery

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "User-Agent" OR "user_agent" OR "http_method" OR "GET " OR "POST ")
| stats count earliest(_time) as first_seen latest(_time) as last_seen by index sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (65 Incidental Matches Across Last 7 Days):** Returned `65` events (`12/08/2026 11:02:23.327` to `12/15/2026 10:19:34.745`)—`64` in `index=main` / `WinEventLog:Microsoft-Windows-Sysmon/Operational` and `1` in `index=main` / `WinEventLog:System` (`12/11/2026 23:52:44.535`)—with no dedicated HTTP server or proxy access logs onboarded yet.

---

## 4. Step 2: HTTP Method, Status Code, Source IP & User-Agent Profile

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "User-Agent" OR "user_agent" OR "http_method" OR "GET " OR "POST ")
| rex field=_raw "(?:User-Agent:\s*|\"User-Agent\":\s*\")(?<ua_raw>[^\"\r\n]+)"
| rex field=_raw "(?:\"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+[^\s\"]+\s+HTTP/[^\"]+\"\s+(?<status_raw>\d{3})|\b(?<method_raw>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\b)"
| eval user_agent=coalesce(http_user_agent, cs_User_Agent, ua_raw, "unknown_or_missing_ua")
| eval http_method=coalesce(method, cs_method, method_raw, "unknown")
| eval status_code=coalesce(status, sc_status, status_raw, "n/a")
| eval src_ip=coalesce(clientip, c_ip, src_ip, "n/a")
| stats count earliest(_time) as first_seen latest(_time) as last_seen dc(src_ip) as unique_srcs values(http_method) as methods values(status_code) as statuses by user_agent
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (65 Events Aggregated Under Missing HTTP Fields):** All `65` matched events mapped to `unknown_or_missing_ua` (`unique_srcs=1`, `methods=unknown`, `statuses=n/a`), confirming the absence of HTTP access log fields in current telemetry.

---

## 5. Step 3: User-Agent Classification

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "User-Agent" OR "user_agent" OR "http_method" OR "GET " OR "POST ")
| rex field=_raw "(?:User-Agent:\s*|\"User-Agent\":\s*\")(?<ua_raw>[^\"\r\n]+)"
| eval user_agent=coalesce(http_user_agent, cs_User_Agent, ua_raw, "")
| eval ua_profile=case(
    len(trim(user_agent))=0, "empty_or_missing_ua",
    match(lower(user_agent), "(curl|wget|python-requests|python-urllib|go-http-client|powershell|nmap|sqlmap|nikto|gobuster|ffuf)"), "scripted_or_cli_tool",
    match(lower(user_agent), "(chrome|edg|firefox|safari|mozilla)"), "browser_like",
    1=1, "other_client"
)
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(user_agent) as sample_uas by ua_profile
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (100% `empty_or_missing_ua`):** All `65` events fell into `empty_or_missing_ua`, establishing a clear telemetry gap for web access logs ahead of HTTP scanner and payload hunting labs.

---

## 6. Next Steps
* **Next Step (Lab 17):** Hunt web vulnerability scanner and reconnaissance indicators in HTTP/web logs.
