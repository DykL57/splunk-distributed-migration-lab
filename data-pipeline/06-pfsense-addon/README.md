# pfSense Add-on: data onboarding and CIM

Onboarding of pfSense firewall logs into Splunk, from raw syslog to the CIM
Network Traffic data model, as one versioned add-on: `lab_ta_pfsense` 1.0.0.

It replaces three earlier search-time apps and closes finding F17 of the
migration project (DHCP and gateway events labelled `pfsense:firewall`).

## Before and after

| Area | Before | After |
| --- | --- | --- |
| Timestamp | Guessed by Splunk from the first header: whole seconds, no time zone | Read from the RFC 5424 header: microseconds and time zone |
| Sourcetype | DHCP and gateway events mixed into `pfsense:firewall` | `pfsense:firewall`, `pfsense:dhcpd`, `pfsense:system` |
| Field extraction | Three apps with overlapping regexes; IGMP events had no `protocol` | Five layered extractions in one app |
| `dvc` | `unknown` | The firewall address |
| `vendor_product` | `pfsense:firewall` | `Netgate pfSense` |
| `direction` | `in` / `out` | `inbound` / `outbound` |
| `rule` | `1` / `2` | The pfSense rule tracking ID |
| `src_interface`, `dest_interface` | Empty | Firewall interface, by direction |
| `transport` | `unknown` for IGMP, `options` for some IPv6 | A value for every event |

The result in the CIM Network Traffic data model:

![CIM Network Traffic validation search showing complete pfSense fields](screenshots/06-after-cim-network-traffic.png)

## How it works

| Tier | Part of the add-on it uses |
| --- | --- |
| IDX01 | Timestamp, line breaking, sourcetype split |
| SPLUNK01 | Field extraction, CIM mapping, eventtype, tags |

The same package is installed on both servers.

## What I learned

- **A calculated field can be invisible to some users.** `EVAL-action` had no read
  permission, so an administrator saw `allowed/blocked` while another role saw
  `pass/block`. A search that counts `action="blocked"` returns 0 for that role,
  with no error.
- **`local` beats `default` across apps.** While the old app was active, its
  `local` settings overrode the same attributes in the new app's `default`.
- **Accelerated data models keep old values.** Events that were already
  summarised did not change after the mapping was fixed.
- **Index-time changes affect new data only.** Search-time changes also apply to
  events that are already indexed.

## Contents

```
lab_ta_pfsense/   The add-on, with its own README
HANDOVER.md       Installation, verification, rollback, limits and open items
screenshots/      Evidence
```
