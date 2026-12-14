# Lab 14: Process Tree Anomalies & MITRE ATT&CK Mapping

## 1. Objective
Detect parent-child process tree anomalies, Living-off-the-Land Binary (LOLBin) executions, and binary path/masquerading indicators using Sysmon `EventCode=1` (`ProcessCreate`), mapped to **MITRE ATT&CK T1059**, **T1218**, and **T1036**.

---

## 2. Step 1: Parent-Child Process Tree Baselines (`EventCode=1`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| rex field=_raw "CommandLine:\s+(?<cmd_line>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval parent=coalesce(ParentImage, parent_image)
| eval cmd=coalesce(CommandLine, cmd_line)
| eval anomaly_flag=case(
    match(lower(parent), "(winword|excel|powerpnt|outlook|acrord32|msedge|chrome|firefox)\.exe$") AND match(lower(image_path), "(cmd|powershell|pwsh|wscript|cscript|mshta|rundll32|regsvr32)\.exe$"), "office_or_browser_shell_spawn",
    match(lower(parent), "(services|svchost|lsass|spoolsv|wmiprvse)\.exe$") AND match(lower(image_path), "(cmd|powershell|pwsh|mshta|rundll32)\.exe$"), "service_or_system_shell_spawn",
    1=1, "baseline"
)
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(parent) as parents values(image_path) as children by anomaly_flag
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (18,778 Baseline Events Across Last 7 Days):** Evaluated `18,778` `baseline` events (`12/07/2026 02:00:36.944` to `12/14/2026 02:40:03.664`) with `0` flagged Office/browser or service shell-spawn anomalies. Normal parent processes included Adobe Acrobat, Google Update, Intel Thunderbolt, Lenovo SmartSense/System Update/VantageService, and Microsoft EdgeUpdate installer paths.

---

## 3. Step 2: LOLBins & Proxy Execution Hunt (**MITRE ATT&CK T1218**)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| rex field=_raw "CommandLine:\s+(?<cmd_line>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval parent=coalesce(ParentImage, parent_image)
| eval cmd=coalesce(CommandLine, cmd_line)
| where match(lower(image_path), "\\\\(mshta|rundll32|regsvr32|certutil|bitsadmin|msiexec|cmstp|wmic|msbuild|installutil)\.exe$")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(parent) as parents values(cmd) as sample_commands by image_path
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (143 Events Across 5 Binaries):** Observed `143` LOLBin events between `12/07/2026` and `12/14/2026`, including `C:\Windows\System32\rundll32.exe` (`46` events), `C:\Windows\SysWOW64\regsvr32.exe` (`39`), `C:\Windows\System32\regsvr32.exe` (`39`), and `C:\Windows\System32\msiexec.exe` (`15`) spawned by legitimate system/installer parents (`svchost.exe`, `services.exe`, `msiexec.exe`, `DesktopAppInstaller`).

---

## 4. Step 3: Binary Path Anomalies & Masquerading (**MITRE ATT&CK T1036**)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval parent=coalesce(ParentImage, parent_image)
| eval path_flag=case(
    match(lower(image_path), "\\\\(svchost|lsass|csrss|services|smss|wininit|taskhostw)\.exe$") AND NOT match(lower(image_path), "^c:\\\\windows\\\\system32\\\\"), "masquerade_system_binary",
    match(lower(image_path), "^c:\\\\(users|programdata|temp)\\\\") OR match(lower(image_path), "\\\\temp\\\\"), "user_or_temp_dir_execution",
    1=1, "standard_path"
)
| where path_flag!="standard_path"
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(parent) as parents by path_flag image_path
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (311 Events Across 55 Unique Combinations):** Flagged `311` `user_or_temp_dir_execution` events (`12/07/2026` to `12/14/2026`) and `0` `masquerade_system_binary` events. Sanitized examples include `C:\Users\<USER>\AppData\Roaming\Zoom\bin\Zoom.exe`, `C:\Users\<USER>\AppData\Local\Programs\Ollama\ollama.exe` / `llama-server.exe`, `C:\Users\<USER>\AppData\Local\Python\pythoncore-3.14-64\python.exe`, `C:\Users\<USER>\AppData\Local\Temp\WinGet\...\setup.exe`, Windows Defender platform binaries under `C:\ProgramData\Microsoft\Windows Defender\Platform\...`, and Lenovo/Fluent Search/Visual C++ Redistributable binaries.

---

## 5. Phase 2 Complete & Next Steps
* **Phase 2 Status:** All endpoint and authentication threat detection labs (**Labs 08–14**) are now documented and complete.
* **Next Step (Phase 3 — Lab 15):** Transition into **Phase 3: Network Security Monitoring & Web Attack Analysis**, starting with outbound network/DNS beaconing hunting (**Sysmon EventCode=3 / EventCode=22**).
