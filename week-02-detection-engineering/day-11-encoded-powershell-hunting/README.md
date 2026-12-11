# Lab 11: Encoded PowerShell & Script Block Hunting (4104 & Sysmon EventCode=1)

## 1. Objective
Hunt for encoded/obfuscated PowerShell command lines in Sysmon process creation telemetry (`EventCode=1`), evaluate PowerShell Script Block logging visibility (`EventCode=4104`), and baseline non-forwarder parent processes spawning PowerShell on `windows-endpoint`, mapped to **MITRE ATT&CK T1059.001** and **T1027**.

---

## 2. Step 1: Encoded vs. Non-Encoded PowerShell Execution (Sysmon `EventCode=1`)

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "CommandLine:\s+(?<cmd_line>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval cmd=coalesce(CommandLine, cmd_line)
| eval parent=coalesce(ParentImage, parent_image)
| where match(lower(image_path), "(powershell|pwsh)\.exe$") OR match(lower(cmd), "(powershell|pwsh)")
| eval is_encoded=if(match(lower(cmd), "(\s-|/)(e|ec|enc|enco|encod|encode|encodedcommand)\b") OR match(cmd, "[A-Za-z0-9+/]{40,}={0,2}"), "yes", "no")
| stats count values(parent) as parents values(cmd) as sample_commands by is_encoded image_path
| sort - is_encoded - count
```

* **Findings (8,865 Events Evaluated, 5 Groups):** Observed `0` encoded PowerShell matches (`is_encoded="yes"`) across `12/03/2026` to `12/10/2026`, with baseline non-encoded activity including `splunk-powershell.exe` (`768`), `Photos.exe` (`10`), `cmd.exe` (`6`), and `SysWOW64\WindowsPowerShell\v1.0\powershell.exe` (`1`).

---

## 3. Step 2: PowerShell Script Block Logging Check (`EventCode=4104`)

```spl
index=main EventCode=4104
| eval endpoint=if(host=="kali", "kali", "windows-endpoint")
| rex field=_raw "ScriptBlockText:\s+(?<script_block>[^\r\n<]+)"
| rex field=_raw "Path:\s+(?<script_path>[^\r\n<]+)"
| eval sb=coalesce(ScriptBlockText, script_block)
| eval spath=coalesce(Path, script_path)
| eval suspicious_flag=if(match(lower(sb), "(frombase64string|encodedcommand|invoke-expression|iex|downloadstring|webclient|bypass|hidden)"), "flagged", "baseline")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(spath) as paths values(suspicious_flag) as flags by endpoint sourcetype
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (0 Events Across Last 30 Days):** No `EventCode=4104` script block events were indexed in `index=main`, highlighting a telemetry visibility gap when `Microsoft-Windows-PowerShell/Operational` script block logging is not enabled or forwarded.

---

## 4. Step 3: Non-Forwarder PowerShell Parent Chains

```spl
index=main sourcetype="WinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=1
| rex field=_raw "Image:\s+(?<proc_image>[^\r\n<]+)"
| rex field=_raw "CommandLine:\s+(?<cmd_line>[^\r\n<]+)"
| rex field=_raw "ParentImage:\s+(?<parent_image>[^\r\n<]+)"
| eval image_path=coalesce(Image, proc_image)
| eval cmd=coalesce(CommandLine, cmd_line)
| eval parent=coalesce(ParentImage, parent_image)
| where match(lower(image_path), "(powershell|pwsh)\.exe$") AND NOT match(lower(parent), "splunk-powershell\.exe$")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(cmd) as sample_commands by parent image_path
| convert ctime(first_seen) ctime(last_seen)
| sort - count
```

* **Findings (8,861 Events Evaluated, 3 Non-Forwarder Parent Processes):** Identified `WTabletServiceISD.exe`, `splunkd.exe`, and `LenovoVantage-(LenovoSystemUpdateAddIn).exe` as non-`splunk-powershell.exe` parent processes. High-priority hunting rules should flag Office, browser, or script-host parents launching PowerShell.

---

## 5. Next Steps
* **Next Step (Lab 12):** Detect Windows and Linux persistence mechanisms across scheduled tasks (`4698`), services (`7045`), registry run/modification keys (Sysmon `EventCode=13`), and cron/systemd entries (**MITRE ATT&CK T1547 / T1053 / T1543**).
