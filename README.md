# Splunk Distributed Migration Lab

Migrating a live, standalone Splunk Enterprise 10.4.1 instance to a distributed
deployment — a dedicated indexer, central licensing and configuration, and Active
Directory sign-in over verified LDAPS — with zero event loss and every change
proven before and after.

> Part of my SOC / Purple Team home lab:
> [soc-purple-team-homelab](https://github.com/DykL57/soc-purple-team-homelab)

---

## What this project shows

- Splitting a standalone instance into a **Search Head** and a dedicated **Indexer**, with central **License Manager**, **Deployment Server** and **Monitoring Console**.
- A **zero-loss, two-phase forwarder migration** — all four Universal Forwarders moved to the new indexer in under 60 seconds.
- Index storage designed so a 100 GB indexer **cannot fill and halt** (one capped volume, 90-day retention).
- Central configuration as apps, **Base Configs style** (one app per role, `lab_*` naming, nothing in `system/local`).
- **AD authentication**: three AD groups mapped to three Splunk roles, over **LDAPS with certificate validation enforced** (proven with a packet capture).
- **OS hardening**: service account with no sudo and no SSH, root SSH blocked, admin via a personal account.
- **25 documented findings** — most of them silent failures, where nothing errors but data or config lands in the wrong place.

---

## Architecture

| Host | IP | Role |
| --- | --- | --- |
| SPLUNK01 | 10.0.20.100 | Search Head, License Manager, Deployment Server, Monitoring Console |
| IDX01 | 10.0.20.101 | Indexer, search peer, license peer |
| DC01 | 10.0.20.10 | Domain controller `lab.local`, DNS, Enterprise Root CA, UF |
| WIN-CL01 / WIN-CL02 | 10.0.30.100 / .101 | Workstations, UF |
| ZEEK01 | lab network | Zeek sensor, Linux UF |
| pfSense | 10.0.20.1 | Gateway; firewall syslog + Suricata EVE to IDX01 |

Before: SPLUNK01 received, indexed and searched everything. After: every source
sends to IDX01, and SPLUNK01 searches it, manages the forwarders, and signs users
in against AD. SPLUNK01 keeps its pre-migration data searchable until it ages out.

All hosts are VMware virtual machines. Splunk Enterprise 10.4.1 on Rocky Linux,
under a 10 GB/day Developer license.

---

## Repository layout

```
configs/
  idx01/            Indexer apps: base, license peer, indexes (volume), receiver, network inputs
  search-head/      SH-local apps: forward-to-indexer, LDAP/LDAPS auth
  deployment-apps/  Pushed to UFs: forwarder outputs, Windows inputs, Perfmon, DC inputs
data-pipeline/
  06-pfsense-addon/ pfSense Add-on: parsing, field extraction, CIM mapping, handover
  07-virustotal-api/ VirusTotal API to Splunk over HEC: Python lookups, alerts, handover
docs/
  findings.md       25 real-world findings (F1-F25) with impact and fix
  troubleshooting.md  Step-by-step diagnosis of the AD login failure
  validation.md     The saved searches that prove each phase
screenshots/        Evidence, by phase
gpo/                PowerShell logging GPO report
```

> **Secrets:** the LDAP bind password in `configs/search-head/lab_sh_ldap_auth/local/authentication.conf`
> is redacted. Set it through Splunk Web or REST; Splunk stores it encrypted (`$7$`)
> after a restart. No credentials, keys or certificates are published in this repo.

---

## Highlights worth reading

- **F2** — a forwarder destination in `system/local/outputs.conf` silently overrides any Deployment Server app.
- **F19** — removing the Indexer role from the SH in distributed mode silently dropped all legacy data from search.
- **F20** — an auth app without `export = system` metadata is invisible to the auth system; every LDAP login fails with no LDAP log line.
- **F24** — Splunk ships LDAP with `TLS_REQCERT never`, so "LDAPS enabled" still accepts any certificate.
- **F25** — editing an app-defined LDAP strategy in Splunk Web writes the change to `system/local`, splitting the config.

See [docs/findings.md](docs/findings.md) for all 25, and
[docs/troubleshooting.md](docs/troubleshooting.md) for the full diagnosis of the
AD login failure.

---

## Mapping to SPLK-1003

Hands-on coverage of 12 of the 17 blueprint sections of the Splunk Enterprise
Certified Admin exam: license management, configuration files and precedence,
indexes, authentication, distributed search, forwarder management, monitor and
network inputs, and the parsing phase.
