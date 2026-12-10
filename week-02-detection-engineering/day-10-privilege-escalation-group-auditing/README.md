# Lab 10: Privilege Escalation & Group Membership Auditing (4728 / 4732 / 4672)

## 1. Objective
Audit Windows local/global security group additions (`EventCode=4728` / `4732`), special privilege assignments (`EventCode=4672`), and Linux privilege/session commands (`linux_secure` / `syslog`) to establish a privilege baseline and identify account manipulation or privilege escalation indicators (**MITRE ATT&CK T1098** and **T1078**).

---

## 2. Step 1: Security Group Membership Additions (`4728` / `4732`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode IN (4728, 4732)
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Group Name|TargetUserName):\s+(?<group_name>[^\r\n<]+)"
| rex field=_raw "(?:Member Name|Account Name):\s+(?<member_acct>[^\r\n<]+)"
| rex field=_raw "(?:Subject|Caller)[^\r\n]*\r?\n\s*Security ID:[^\r\n]*\r?\n\s*Account Name:\s+(?<actor_acct>[^\r\n<]+)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(member_acct) as members values(actor_acct) as actors by endpoint EventCode group_name
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (1 Event on `windows-endpoint`):** Recorded `EventCode=4732` adding `<local-user>` to `Event Log Readers` at `12/03/2026 13:16:04.964`.
* **Detection Tuning Note:** High-sensitivity groups such as `Administrators`, `Remote Desktop Users`, `Backup Operators`, and `Event Log Readers` should be monitored for unexpected additions outside approved administrative changes.

---

## 3. Step 2: Special Privileges Assigned to New Logons (`EventCode=4672`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode=4672
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Account Name|TargetUserName):\s+(?<acct>[^\r\n<]+)"
| rex field=_raw "(?:Privileges):\s+(?<privileges>[^\r\n<]+)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(privileges) as priv_list by endpoint acct
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (1,419 Events Evaluated, 4 Aggregated Accounts on `windows-endpoint`):** Observed `SYSTEM` (`1,387`, `SeAssignPrimaryTokenPrivilege`), `<local-user>` (`27`, `SeSecurityPrivilege`), `SplunkForwarder` (`3`, `SeSecurityPrivilege`), and `DWM-2` (`2`, `SeAssignPrimaryTokenPrivilege`).

---

## 4. Step 3: Linux Privilege & Session Activity (`linux_secure` / `syslog`)

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| search "usermod" OR "groupadd" OR "gpasswd" OR "sudoers" OR "COMMAND=" OR "session opened for user root"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(_raw) as sample_events by sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (22 `syslog` Events on `kali`):** Captured `CRON` root session openings and `sudo` administrative commands (`apt update`, `apt install -y rsyslog`, `systemctl enable --now rsyslog`, Splunk monitor commands, `splunk start`, and `journalctl` log exports) between `12/04/2026 12:55:01` and `12/04/2026 13:36:31`, with no group-modification or `sudoers` changes.

---

## 5. Next Steps
* **Next Step (Lab 11):** Hunt encoded PowerShell commands and PowerShell Script Block logging (`EventCode=4104` and Sysmon `EventCode=1`) mapped to **MITRE ATT&CK T1059.001**.
