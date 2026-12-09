# Lab 09: Brute-Force & Failed Authentication Detection (4625 / 4624)

## 1. Objective
Build and validate Search Processing Language (SPL) detection and correlation queries for failed Windows logons (`EventCode=4625`), failed-to-successful logon correlation (`4625` followed by `4624`), and Linux authentication/privilege events (`linux_secure` / `syslog`), mapped to **MITRE ATT&CK T1110 (Brute Force)** and **T1078 (Valid Accounts)**.

---

## 2. Step 1: Windows Failed Logon Hunt (`EventCode=4625`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4625
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Account Name|TargetUserName):\s+(?<acct>[^\r\n<]+)"
| rex field=_raw "(?:Logon Type):\s+(?<logon_type>\d+)"
| rex field=_raw "(?:Status|Sub Status):\s+(?<status_code>0x[0-9a-fA-F]+)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(status_code) as status_codes by endpoint acct logon_type
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (1 Event on `windows-endpoint`):** Observed a single `EventCode=4625` event for machine account `ENDPOINT` (logon type `2`, status code `0xC000006D`) at `12/03/2026 12:30:55.119`. A single isolated failure does not indicate a brute-force burst.

---

## 3. Step 2: Failed-to-Successful Logon Correlation (`4625` vs. `4624`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode IN (4625, 4624)
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Account Name|TargetUserName):\s+(?<acct>[^\r\n<]+)"
| rex field=_raw "(?:Logon Type):\s+(?<logon_type>\d+)"
| where acct!="" AND acct!="-"
| stats count(eval(EventCode=4625)) as failed_4625 count(eval(EventCode=4624)) as success_4624 values(logon_type) as logon_types earliest(_time) as first_seen latest(_time) as last_seen by endpoint acct
| where failed_4625 > 0 OR success_4624 > 0
| convert ctime(first_seen) ctime(last_seen)
| sort - failed_4625 - success_4624
```

* **Findings (1,379 Events Evaluated, 1 Aggregated Row):** For `ENDPOINT` on `windows-endpoint` across `12/01/2026 08:10:18.099` to `12/08/2026 07:59:48.118`, recorded `failed_4625=1` and `success_4624=1378` across logon types `2`, `5`, and `7`.
* **Detection Rule Logic:** In production alerting, threshold high-frequency `4625` failures per source/account over a tight time window (e.g., `bin _time span=5m | stats count as failures by endpoint acct | where failures >= 5`) and flag accounts with both elevated `4625` counts and subsequent `4624` logons.

---

## 4. Step 3: Linux Authentication & Privilege Events (`linux_secure` / `syslog`)

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| search "Failed password" OR "authentication failure" OR "Invalid user" OR "pam_unix" OR "sudo"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(_raw) as sample_events by sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (39 `syslog` Events on `kali`):** Captured `pam_unix(cron:session)` root session events, `xfce4-screensaver-dialog` (`pam_unix(xfce4-screensaver:account)`) `setuid failed: Operation not permitted` entries, and `pam_unix(sudo:session)` administrative commands between `12/04/2026 12:55:01` and `12/04/2026 13:36:31`, with no SSH brute-force failures observed.

---

## 5. Next Steps
* **Next Step (Lab 10):** Audit Windows privilege escalation and group membership changes (`EventCode=4728` / `4732` / `4672`) and local privilege anomalies (**MITRE ATT&CK T1098 / T1078**).
