# Lab 18: SQL Injection & XSS Payload Hunting in Web Logs

## 1. Objective
Hunt SQL injection (SQLi) and Cross-Site Scripting (XSS) payload patterns across web/HTTP log events in Splunk, mapped to **MITRE ATT&CK T1190 (Exploit Public-Facing Application)** and **T1059.007 (Command and Scripting Interpreter: JavaScript)**.

---
## 2. Step 1: SQL Injection (SQLi) Payload Hunt

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "GET " OR "POST " OR "PUT " OR "HEAD " OR "uri" OR "query")
| eval raw_lower=lower(_raw)
| rex field=_raw "^(?<ip_raw>\d{1,3}(?:\.\d{1,3}){3})\b"
| eval src_ip=coalesce(clientip, c_ip, src_ip, ip_raw, "unknown")
| eval sqli_hit=case(
    match(raw_lower, "(union(\s|%20|\+)+select|select(\s|%20|\+)+.+(\s|%20|\+)+from|information_schema)"), "sql_union_or_schema",
    match(raw_lower, "(sleep\s*\(|benchmark\s*\(|waitfor\s+delay|pg_sleep)"), "sql_time_based",
    match(raw_lower, "(%27|')\s*(or|and)(\s|%20|\+)+[\"'0-9a-zA-Z_]+(\s|%20|\+)*=|(\s|%20|\+)(or|and)(\s|%20|\+)+1\s*=\s*1"), "sql_boolean_or_tautology",
    match(raw_lower, "(xp_cmdshell|drop\s+table|insert\s+into|update\s+.+\s+set|--\s|%2d%2d)"), "sql_stacked_or_comment",
    1=1, "none"
)
| where sqli_hit!="none"
| stats count earliest(_time) as first_seen latest(_time) as last_seen dc(src_ip) as unique_srcs values(src_ip) as src_ips values(_raw) as sample_events by sqli_hit
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` SQLi payload matches (`12/10/2026` to `12/17/2026`).

---

## 3. Step 2: Cross-Site Scripting (XSS) Payload Hunt

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "GET " OR "POST " OR "PUT " OR "HEAD " OR "uri" OR "query")
| eval raw_lower=lower(_raw)
| rex field=_raw "^(?<ip_raw>\d{1,3}(?:\.\d{1,3}){3})\b"
| eval src_ip=coalesce(clientip, c_ip, src_ip, ip_raw, "unknown")
| eval xss_hit=case(
    match(raw_lower, "(<script|%3cscript|</script|%3c/script)"), "script_tag_injection",
    match(raw_lower, "(on(error|load|click|mouseover|focus|blur|submit)\s*=|%6fn(error|load|click|mouseover)=)"), "event_handler_injection",
    match(raw_lower, "(javascript\s*:|vbscript\s*:|data\s*:\s*text/html|alert\s*\(|prompt\s*\(|confirm\s*\(|document\.cookie|document\.domain)"), "js_uri_or_sink_call",
    1=1, "none"
)
| where xss_hit!="none"
| stats count earliest(_time) as first_seen latest(_time) as last_seen dc(src_ip) as unique_srcs values(src_ip) as src_ips values(_raw) as sample_events by xss_hit
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 7 Days):** Returned `0` XSS payload matches (`12/10/2026` to `12/17/2026`).

---

## 4. Step 3: Combined Web Exploitation Probe Summary

```spl
index=* (sourcetype=*http* OR sourcetype=*web* OR sourcetype=*apache* OR sourcetype=*nginx* OR sourcetype=*iis* OR sourcetype=*proxy* OR "GET " OR "POST " OR "PUT " OR "HEAD ")
| eval raw_lower=lower(_raw)
| eval attack_type=case(
    match(raw_lower, "(union(\s|%20|\+)+select|sleep\s*\(|benchmark\s*\(|information_schema|xp_cmdshell|(%27|')\s*(or|and))"), "sqli_indicator",
    match(raw_lower, "(<script|%3cscript|on(error|load|click|mouseover)\s*=|javascript\s*:|alert\s*\(|document\.cookie)"), "xss_indicator",
    1=1, "non_sqli_xss_or_baseline"
)
| stats count earliest(_time) as first_seen latest(_time) as last_seen by attack_type
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (2 Events Across Last 7 Days):** Returned `2` events categorized as `non_sqli_xss_or_baseline` (`12/11/2026 23:52:44.535` to `12/15/2026 15:31:27.855`), with `0` SQLi or XSS indicator matches.

---

## 5. Next Steps
* **Next Step (Lab 19):** Hunt internal lateral movement and east-west port checks across endpoint and network telemetry.