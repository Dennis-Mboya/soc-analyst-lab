# Lab 08: Multi-Source Threat Hunting & Privilege/Execution Baselining

## 1. Objective
Kick off **Phase 2: Endpoint & Authentication Threat Detection** by building repeatable Search Processing Language (SPL) hunting queries across Windows Security logs (`4624`/`4672`), Windows Sysmon process creation (`EventCode=1`), and Linux authentication/privilege logs (`linux_secure` / `syslog`) to separate routine baseline activity from high-risk execution or privilege behavior.

---

## 2. Hunt 1: Windows Logon & Special Privilege Baseline (`4624` / `4672`)

```spl
index=main sourcetype="WinEventLog:Security" EventCode IN (4624, 4672)
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "(?:Account Name|TargetUserName):\s+(?<acct>[^\r\n<]+)"
| rex field=_raw "(?:Logon Type):\s+(?<logon_type>\d+)"
| stats count earliest(_time) as first_seen latest(_time) as last_seen by endpoint EventCode acct logon_type
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (2,820 Events, 5 Aggregated Groups):** On `windows-endpoint`, `EventCode=4624` activity was led by machine account logon type `5` (Service, `1,367` events), followed by machine account logon type `2` (Interactive, `49`), interactive local user logon type `2` (`4`), machine account logon type `7` (Unlock, `2`), and anonymous/network logon type `3` (`1`).
* **Detection Tuning Note:** High-volume machine-account Service (`5`) and Unlock (`7`) logons form normal endpoint noise; hunting rules should focus on unexpected interactive/network logons, anomalous source hosts, or `EventCode=4672` privilege assignments outside maintenance windows.

---

## 3. Hunt 2: Living-off-the-Land & Administrative Binary Execution (Sysmon `EventCode=1`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "CommandLine:\s+(?<cmd_line>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval cmd=coalesce(CommandLine, cmd_line)
| eval parent=coalesce(ParentImage, parent_image)
| where match(lower(image_path), "(powershell|pwsh|cmd|wscript|cscript|mshta|rundll32|regsvr32|certutil|bitsadmin|whoami|net|schtasks)\.exe$")
| stats count values(parent) as parents values(cmd) as sample_commands by image_path
| sort - count
```

* **Findings (4,335 Events Evaluated, 8 Aggregated Binary Rows):** Matched administrative and scripting binaries on `windows-endpoint`, including `powershell.exe` (`3,628`), `splunk-powershell.exe` (`570`), and `cmd.exe` (`80`).
* **Detection Tuning Note:** Distinguishing `splunk-powershell.exe` and expected admin/scripted runs from unusual parent-child chains (such as browsers, Office applications, or script interpreters launching shells) reduces false positives during triage.

---

## 4. Hunt 3: Linux Privilege & Authentication Events (`linux_secure` / `syslog`)

```spl
index=main sourcetype IN ("linux_secure", "syslog")
| search "sudo" OR "sshd" OR "authentication failure" OR "Failed password" OR "session opened"
| rex field=_raw "(?<service>sudo|sshd|su)(?:\[(?<pid>\d+)\])?"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(_raw) as sample_events by service
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (23 `sudo` Events on `kali`):** Captured `pam_unix(sudo:session)` open/close events and administrative commands (`apt update`, `apt install -y rsyslog`, `systemctl enable --now rsyslog`, Splunk forwarder/monitor commands, `splunk start`, and `journalctl` inspections) between `12/04/2026 13:30:45` and `12/04/2026 13:36:31`.

---

## 5. Next Steps
* **Next Step (Lab 09):** Translate these baseline hunting patterns into brute-force / authentication anomaly detection rules with explicit alert logic, false-positive exclusions, and MITRE ATT&CK technique mappings.
