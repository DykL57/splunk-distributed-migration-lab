# Findings

25 findings logged during the migration, each with its impact and fix. The common
thread: most were **silent failures** — nothing errored, data or settings just went
somewhere unexpected.

## Configuration precedence and visibility

| # | Finding | Impact |
| --- | --- | --- |
| F2 | A forwarder destination in `system/local/outputs.conf` (written by `add forward-server`) overrides any Deployment Server app. | A central outputs change silently does nothing. |
| F3 | Splunk merges stanzas key by key; precedence only settles conflicting keys. | A missing `index` can be added centrally to an installer's stanza. |
| F4 | App precedence is ASCII order, so `SplunkUniversalForwarder` (uppercase) beats `lab_*`. | Installer config wins conflicts against central apps. |
| F7 | btool shows the configuration on disk, not what the running process loaded. | A "verified" change may not be live yet. |
| F20 | An app holding `authentication.conf` without `export = system` metadata is invisible to the auth system. | Every LDAP login fails, with no LDAP line in the log. |
| F25 | Editing an app-defined LDAP strategy in Splunk Web writes to `system/local`, including the bind password. | Config splits in two; the app shows port 389 while 636 runs. |

## Silent data and search problems

| # | Finding | Impact |
| --- | --- | --- |
| F5 | The UF MSI installer writes Perfmon and WinEventLog inputs with no index. | Data lands in `main`; hosts drift apart. |
| F9 | Indexes created in Splunk Web default to a 500 GB cap each. | A 100 GB indexer can fill and stop indexing. |
| F16 | The search head's own `Splunk_TA_nix` inputs had no index. | OS data lands in `main` and later outside the volume. |
| F17 | pfSense sends firewall, DHCP and gateway events to one UDP input, all labelled `pfsense:firewall`. | Mislabelled data; Suricata JSON needs the syslog header stripped. |
| F19 | In distributed mode, the Monitoring Console makes its indexer group the default search group. | Removing the Indexer role from SPLUNK01 hid all legacy data, with no error. |
| F22 | In 10.4, logins are recorded in `_audit` as `action=success/failure`, not `action="login attempt"`. | Login-monitoring searches return 0 rows while logins happen. |

## Platform behaviour

| # | Finding | Impact |
| --- | --- | --- |
| F1 | The free 10 GB Developer license works as a remote License Manager. | A distributed lab runs on one free license. |
| F6 | The 10.4 Agent Management wizard creates apps with `restartSplunkd = false`. | "Successfully deployed" while the UF runs old config. |
| F8 | Search-peer trust keys are stored under the search head's `serverName`. | Renaming after peering breaks trust. |
| F10 | A VM created as `guestOS = "ubuntu"` gets a NIC that RHEL 9 cannot use. | No network after install; fixed with `vmxnet3`. |
| F11 | Under systemd, `splunk restart` run as the splunk user hangs. | Config changes silently not applied. |
| F15 | A renamed Windows host kept its old UF `serverName` and a leftover install folder. | Confusing ownership for whoever maintains the host. |
| F18 | A full Splunk instance parses its own data before forwarding, like a heavy forwarder. | Index-time props for SH data must live on the SH. |

## Windows logging

| # | Finding | Impact |
| --- | --- | --- |
| F12 | PowerShell logging differed on every host; the DC's PowerShell log was not collected. | Script-block detections worked on one host only. |
| F13 | With no policy, Windows logs 4104 only for code it considers suspicious. | False sense of coverage. |
| F14 | PowerShell reads logging policy at process start. | Tests in an old console look like a failed GPO. |

## Security

| # | Finding | Impact |
| --- | --- | --- |
| F21 | A bind password written straight into `authentication.conf` stays plaintext until restart; `sed` can corrupt it. | Service-account secret readable on disk. |
| F23 | The Splunk service account had full sudo, and no personal admin account existed. | Any code execution in Splunk becomes root. |
| F24 | Splunk ships `ldap.conf` with `TLS_REQCERT never`. | "LDAPS enabled" still accepts any certificate, so passwords are exposed to man-in-the-middle. |
