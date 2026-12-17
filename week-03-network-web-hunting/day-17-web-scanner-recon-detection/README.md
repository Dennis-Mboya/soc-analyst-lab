# Lab 17: Web Vulnerability Scanner & Recon Detection

## 1. Objective
Hunt web reconnaissance, scanner `User-Agent` signatures, high-rate `404`/`403` enumeration responses, and sensitive-path probes in HTTP/web access logs, mapped to **MITRE ATT&CK T1595 (Active Scanning)** and **T1592 (Gather Victim Host Information)**.

---

## 2. Phase 3 Lab Tracking Table

| Lab | Title | Status | Report |
| :--- | :--- | :--- | :--- |
| 15 | Outbound Network & DNS Beaconing Detection (Sysmon 3 / 22) | Completed | [View Lab](week-03-network-web-hunting/day-15-outbound-dns-beaconing/README.md) |
| 16 | HTTP Traffic Baseline & User-Agent Profiling | Completed | [View Lab](week-03-network-web-hunting/day-16-http-baseline-user-agent/README.md) |
| 17 | Web Vulnerability Scanner & Recon Detection | Completed | [View Lab](week-03-network-web-hunting/day-17-web-scanner-recon-detection/README.md) |
| 18 | SQL Injection & XSS Payload Hunting in Web Logs | Planned | Pending |
| 19 | Internal Lateral Movement & East-West Port Checks | Planned | Pending |
| 20 | Threat-Intel & Asset Lookup Enrichment (`lookup` / `inputlookup`) | Planned | Pending |
| 21 | Phase 3 Network & Web Threat Hunting Dashboard | Planned | Pending |

---

## 3. Step 1: Scanner & Recon User-Agent Hunt

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "User-Agent" OR "user_agent" OR "http_method" OR "GET " OR "POST ")
| rex field=_raw "(?:User-Agent:\s*|\"User-Agent\":\s*\")(?<ua_raw>[^\"\r\n]+)"
| eval user_agent=coalesce(http_user_agent, cs_User_Agent, ua_raw, "")
| eval scanner_tool=case(
    match(lower(user_agent), "sqlmap"), "sqlmap",
    match(lower(user_agent), "nikto"), "nikto",
    match(lower(user_agent), "gobuster"), "gobuster",
    match(lower(user_agent), "ffuf"), "ffuf",
    match(lower(user_agent), "dirbuster|dirb"), "dirb_or_dirbuster",
    match(lower(user_agent), "nmap"), "nmap",
    match(lower(user_agent), "wpscan"), "wpscan",
    match(lower(user_agent), "masscan|zgrab| nuclei|nuclei"), "mass_or_template_scanner",
    match(lower(user_agent), "curl|wget|python-requests|python-urllib|go-http-client"), "scripted_http_client",
    1=1, "other_or_none"
)
| where scanner_tool!="other_or_none"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(user_agent) as sample_uas by scanner_tool
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` scanner or scripted HTTP `User-Agent` matches (`12/09/2026` to `12/16/2026`).

---

## 4. Step 2: High-Rate `404` / `403` & Sensitive-Path Recon Hunt

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "GET " OR "POST " OR "PUT " OR "HEAD ")
| rex field=_raw "(?:\"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+(?<uri_raw>[^\s\"]+)\s+HTTP/[^\"]+\"\s+(?<status_http>\d{3})|\b(?<status_code_num>40[0-9]|41[0-9]|50[0-9])\b)"
| rex field=_raw "^(?<ip_raw>\d{1,3}(?:\.\d{1,3}){3})\b"
| eval src_ip=coalesce(clientip, c_ip, src_ip, ip_raw, "unknown")
| eval status_code=coalesce(status, sc_status, status_http, status_code_num, "n/a")
| eval uri_path=coalesce(uri_path, cs_uri_stem, uri_raw, "n/a")
| eval recon_path_hit=if(match(lower(uri_path), "(\.git|\.env|wp-admin|wp-login|phpmyadmin|admin|config|backup|\.bak|\.sql|etc/passwd|actuator|server-status)"), "yes", "no")
| where status_code IN ("403", "404") OR recon_path_hit="yes"
| stats count dc(uri_path) as unique_uris values(status_code) as statuses values(recon_path_hit) as recon_hits earliest(_time) as first_seen latest(_time) as last_seen by src_ip
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` `403`/`404` enumeration or sensitive-path probe hits (`12/09/2026` to `12/16/2026`).

---

## 5. Step 3: Web Request Volume & Status Distribution

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "GET " OR "POST " OR "PUT " OR "HEAD ")
| rex field=_raw "(?:\"(?:GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\s+[^\s\"]+\s+HTTP/[^\"]+\"\s+(?<status_raw>\d{3})|\b(?<method_raw>GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH)\b)"
| eval status_code=coalesce(status, sc_status, status_raw, "unknown_or_missing")
| eval method_name=coalesce(method, cs_method, method_raw, "unknown_or_missing")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(method_name) as methods by status_code
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (2 Events Across Last 7 Days):** Returned `2` incidental matches (`12/11/2026 23:52:44.535` to `12/15/2026 15:31:27.855`) with `status_code=unknown_or_missing` and `methods=unknown_or_missing`, reinforcing that dedicated HTTP server or proxy logs are not yet ingested.

---

## 6. Next Steps
* **Next Step (Lab 18):** Hunt SQL injection and cross-site scripting (XSS) payload patterns in web request URIs, query strings, and bodies.