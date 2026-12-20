# Lab 20: Threat-Intel & Asset Lookup Enrichment (`lookup` / `inputlookup`)

[<- Back to Portfolio README](../../README.md)

## 1. Objective
Build CSV-backed asset inventory and threat-intelligence lookup tables in Splunk Enterprise and enrich observed Windows, Linux, and web IP telemetry with `inputlookup` and `lookup` to prioritize triage across MITRE ATT&CK **T1071**, **T1021**, and **T1190**.

## 2. Lookup Creation & Verification (`outputlookup` / `inputlookup`)
Because the restricted lab shell closed on `exit`, both lookup CSVs were generated and persisted directly in Splunk's lookup store via `outputlookup`, then verified together (6 total records: 4 assets, 2 indicators).

- `asset_inventory.csv`: `192.168.56.1` (`windows-endpoint`), `192.168.56.101` (`kali`), `100.123.2.65` (`overlay-peer-a`), `100.115.15.91` (`overlay-peer-b`).
- `threat_intel_ips.csv`: `198.51.100.44` (`c2-beacon-test`, high confidence), `203.0.113.77` (`scanner-probe-test`, medium confidence).

```spl
| inputlookup asset_inventory.csv
| append [| inputlookup threat_intel_ips.csv]
```

## 3. Telemetry Enrichment & IOC Correlation
Enriched `index=main` network, authentication, and web/proxy events over the last 7 days against both lookup tables.

```spl
index=main (EventCode=3 OR EventCode IN (4624,4648) OR sourcetype=*http* OR sourcetype=*web* OR sourcetype=*proxy*)
| rex field=_raw "SourceIp:\s+(?<sysmon_src>[^\r\n<]+)"
| rex field=_raw "DestinationIp:\s+(?<sysmon_dst>[^\r\n<]+)"
| rex field=_raw "(?:Source Network Address|IpAddress):\s+(?<sec_src>[^\r\n<]+)"
| rex field=_raw "^(?<web_src>\d{1,3}(?:\.\d{1,3}){3})\b"
| eval observed_ip=coalesce(sysmon_dst, sysmon_src, sec_src, web_src)
| where isnotnull(observed_ip) AND observed_ip!="" AND observed_ip!="-"
| lookup asset_inventory.csv ip AS observed_ip OUTPUT hostname os criticality owner_team environment
| lookup threat_intel_ips.csv indicator AS observed_ip OUTPUT ioc_type threat_family confidence tlp
| eval ti_match=if(isnotnull(threat_family), "yes", "no")
| stats count earliest(_time) as first_seen latest(_time) as last_seen values(hostname) as hosts values(criticality) as criticalities values(threat_family) as ti_families by observed_ip ti_match
| convert ctime(first_seen) ctime(last_seen)
| sort - ti_match - count
```

- **Findings (14 Unique IPs, 0 Threat-Intel Matches):** No traffic matched `198.51.100.44` or `203.0.113.77` (`ti_match=no` across all rows). Inventory enrichment resolved `100.123.2.65` (`overlay-peer-a`, `medium`, count `3`) and `100.115.15.91` (`overlay-peer-b`, `medium`, count `1`). Loopback (`127.0.0.1`, count `48`) and external IPs such as `2.22.197.23` (`4`) and `170.114.52.5` (`3`) lacked inventory mappings.

## 4. OPSEC & Coverage Notes
- Lookups use RFC 5737 test/documentation ranges (`198.51.100.0/24`, `203.0.113.0/24`) and sanitized overlay labels.
- Unmapped external IPs highlight a gap for automated CIDR/ASN enrichment and periodic feed ingestion.

## 5. Next Steps
* **Next Step (Lab 21):** Build the **Phase 3 Network & Web Threat Hunting Dashboard** to visualize outbound connections, DNS lookups, HTTP/web findings, lateral-movement checks, and threat-intel/asset lookup enrichments in Splunk.
