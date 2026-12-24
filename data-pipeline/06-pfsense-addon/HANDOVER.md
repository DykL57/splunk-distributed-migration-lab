# Handover: pfSense Add-on 1.0.0

| | |
| --- | --- |
| Delivered | 2026-12-24 |
| Package | `lab_ta_pfsense` 1.0.0 |
| Installed on | IDX01 (Indexer), SPLUNK01 (Search Head) |
| Splunk | Enterprise 10.4.1, CIM app 8.6.0 |

## 1. Scope

**Included:** parsing of pfSense syslog, separation by program, field extraction
for filterlog (IPv4 and IPv6), and mapping to CIM Network Traffic.

**Not included:** network inputs, indexes, field extraction for DHCP and system
events, and Suricata.

## 2. Data flow

1. pfSense sends syslog in RFC 5424 format to IDX01, UDP 5514.
2. The input (`lab_network_inputs`) assigns `sourcetype = pfsense:firewall` and `index = pfsense`.
3. IDX01 breaks the lines, reads the timestamp and moves DHCP and system events to their own sourcetypes.
4. `lab_pfsense_nullqueue`, a separate app on IDX01, drops blocked IPv4 broadcast traffic.
5. SPLUNK01 extracts the fields and maps them to CIM at search time.

## 3. Installation

Run on each server, from the folder that contains `lab_ta_pfsense/`:

```bash
sudo cp -r lab_ta_pfsense /opt/splunk/etc/apps/
sudo chown -R --reference=/opt/splunk/etc/apps/search /opt/splunk/etc/apps/lab_ta_pfsense
sudo -u splunk /opt/splunk/bin/splunk btool check
```

- **Indexer:** restart Splunk. UDP events sent during the restart are lost.
- **Search Head:** open `/en-US/debug/refresh` as an administrator. No restart is needed.

For an upgrade, first move the existing folder out of `etc/apps`, so that removed
files do not stay behind.

## 4. Verification

**`LAB - pfSense - Timestamp and Sourcetype Validation`:** new events show `yes`.

```spl
index=pfsense
| rex "^\S+\s+\d+\s\S+\s\S+\s1\s(?<event_ts>\S+)"
| eval diff_sec=round(abs(_time-strptime(event_ts,"%Y-%m-%dT%H:%M:%S.%6N%:z")),3)
| eval timestamp_ok=if(diff_sec<0.001,"yes","no")
| stats count max(diff_sec) as max_diff by sourcetype timestamp_ok
```

**`LAB - pfSense - Field Extraction Coverage`:** all columns equal `count`, except
`dest_port` (TCP and UDP only) and `tcp_flags` (TCP only).

```spl
index=pfsense sourcetype=pfsense:firewall filterlog
| stats count count(tracker) as tracker count(packet_length) as packet_length count(ttl) as ttl count(src_ip) as src_ip count(dest_ip) as dest_ip count(dest_port) as dest_port count(tcp_flags) as tcp_flags by ip_version protocol
```

**`LAB - pfSense - CIM Network Traffic Validation`:** `vendor_product` is
`Netgate pfSense` and `dvc` is the firewall address.

```spl
| tstats count values(All_Traffic.rule) as rule values(All_Traffic.src_interface) as src_interface values(All_Traffic.dest_interface) as dest_interface from datamodel=Network_Traffic where index=pfsense by All_Traffic.dvc All_Traffic.vendor_product All_Traffic.direction All_Traffic.transport All_Traffic.action
```

## 5. Acceptance results

| Test | Result |
| --- | --- |
| Timestamp and header patterns, 7 days before deployment | 870,818 of 870,818 events matched |
| Common, IP and port patterns against a comma split, 7 days | 858,379 of 858,379 filterlog events matched |
| Field coverage after deployment, 24 hours | 106,864 events; addresses, rule ID, length and TTL complete |
| Live check after installing 1.0.0 | `_time` exact, CIM values correct |
| Fields used by `DET-010` and `SIM3_ALERT_Port_Scan` | Present, `blocked` counted correctly |
| Offline samples (IPv4, IPv6, DHCP, dhcp6c, dpinger) | 10 of 10 passed |

## 6. Design decisions

| Decision | Reason |
| --- | --- |
| Keep the name `pfsense:firewall` | Existing detections filter on it |
| `protocol` stays `tcp` / `udp` | `DET-010` filters on it. CIM describes this field as layer 3 |
| `bytes` is not filled | pfSense logs one packet's length, not the volume of a connection |
| Old apps disabled, not deleted | Fast rollback |

## 7. Known limits

- `transport` can be `igmp` or `hopopt`, which are outside the values CIM lists.
- `direction` is relative to the firewall interface, not to the organisation's network.
- A forwarded connection can be logged twice, once inbound and once outbound.
- The timestamp settings expect the header that Splunk adds to UDP syslog. Test them again if the transport changes.

## 8. Rollback

**Search Head:** enable `pfsense_lab`, `lab_pfsense_ipv6_fields` and
`lab_pfsense_ipversion` in Manage Apps, move `lab_ta_pfsense` out of `etc/apps`,
then open `/en-US/debug/refresh`.

**Indexer:** move `lab_ta_pfsense` out of `etc/apps` and restart Splunk. New events
return to guessed timestamps and a single sourcetype.

## 9. Open items

- `pfsense:system` was tested on samples only. No such event has arrived since deployment.
- The only IPv4 ICMP message type seen in the data is `request`.
- Remove the three disabled apps after 2026-12-31 if no issue is found.
