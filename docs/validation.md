# Validation

No phase was closed on "it looks fine". Each has a saved report or a command whose
output proves the result. Screenshots are in [`../screenshots`](../screenshots).

| Phase | Proof (saved search) | Result |
| --- | --- | --- |
| Licensing | `LIC - License Peers Status` | Both instances in `auto_generated_pool_enterprise`, 0 warnings |
| Distributed search | `DS - Search Peers Status` | IDX01 Up, bundle replication successful |
| Search across peers | `DS - Events by Search Peer (15m)` | One search returns data from both instances |
| Cutover | `MIG - Events by Indexer per Host (15m)` | Each host stops on SPLUNK01 and continues on IDX01; no gap |
| Parsing on new indexer | `MIG - Sourcetypes on IDX01 (15m)` | Index-time parsing correct on IDX01 |
| Index health | Monitoring Console (distributed) | IDX01 normal, all queues 0% |
| PowerShell GPO | `PS - SBL Test Marker (15m)` | Marker string in 4104 on all 3 Windows hosts; no 4105/4106 |
| Network sources | `MIG - Syslog Sources by Indexer (15m)` | Suricata and pfSense moved to IDX01 |
| `main` stays empty | `HEALTH - Unexpected Data in main (24h)` | Ongoing guard |
| AD role mapping | `AUTH - LDAP Users and Roles` | admin / power / user each assigned to the right test user |
| AD sign-in | `AUTH - Login Attempts (1h)` | All three users succeeded |
| LDAPS on the wire | `tcpdump` on SPLUNK01 | Full TLS session on port 636; zero packets on 389 |
| Config location | `splunk btool ... --debug` | Auth settings come only from `lab_sh_ldap_auth` |
| OS access | `/var/log/secure` | `splunk` refused by `DenyUsers`, root refused, admin accepted |

## Notes

**The login report had to be rewritten for 10.4** (finding F22). The classic
`action="login attempt"` returns nothing; use:

```spl
index=_audit earliest=-1h action IN ("success","failure") info IN ("succeeded","failed")
| table _time user action info
| sort - _time
```

**Always pair `earliest` with `latest=now` in `tstats`**, or future-dated events
are counted.
