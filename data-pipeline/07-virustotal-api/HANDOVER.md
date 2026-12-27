# Handover: VirusTotal API integration

| | |
| --- | --- |
| Delivered | 2026-12-27 |
| Runs on | SPLUNK01 (Search Head), writes to IDX01 (Indexer) |
| Splunk | Enterprise 10.4.1 |
| Dependencies | Python 3.9 or later, standard library only |

## 1. Scope

**Included:** SHA256 lookups for Sysmon events, verdicts in Splunk, two alerts and a review report.

**Not included:** IP address, domain and URL lookups, file uploads, and automatic response.

## 2. Accounts and secrets

| Item | Location | Can do |
| --- | --- | --- |
| OS user `svc_vt` | SPLUNK01, no login shell | Run the script |
| VirusTotal API key | `/etc/lab_vt/vt_api_key` | Lookups on the account's quota |
| Splunk token, user `lab_svc_vt` | `/etc/lab_vt/splunk_token` | Search `sysmon` only (role `lab_vt_reader`) |
| HEC token `lab_hec_virustotal` | `/etc/lab_vt/hec_token` | Write to `virustotal` only |

The secret files belong to `root:svc_vt` with mode 640. Enter each secret with
`read -rsp`, so that it is not shown or kept in the shell history.

The script sends a token only to a server whose certificate matches the SHA256
fingerprint in `lab_vt.ini`. The lab certificates are self-signed. In production,
use certificates from a trusted CA and normal validation.

## 3. Installation

**IDX01:** add `splunk/idx01/indexes.conf` and `splunk/idx01/inputs.conf` to the
existing apps, set a new token (`uuidgen`) and restart Splunk.

**SPLUNK01, Splunk:**

1. Copy `splunk/search-head/lab_vt_reader` to `etc/apps` and restart Splunk.
2. Create the user `lab_svc_vt` with only the role `lab_vt_reader`, and a token for it (Settings > Tokens).
3. Add `virustotal` to the roles that should read it. In this lab, `srchIndexesAllowed` is an explicit list.
4. Create the alerts and the report from `splunk/search-head/savedsearches.conf`.

**SPLUNK01, script:**

```bash
sudo useradd --system --home-dir /opt/lab_vt --create-home --shell /sbin/nologin svc_vt
sudo install -d -o root -g svc_vt -m 750 /etc/lab_vt
sudo install -o root -g root -m 755 script/vt_lookup.py /usr/local/bin/vt_lookup.py
sudo install -o root -g svc_vt -m 640 script/lab_vt.ini /etc/lab_vt/lab_vt.ini
sudo install -o root -g root -m 644 systemd/lab-vt-lookup.* /etc/systemd/system/
```

Create the three secret files, then set both fingerprints in `/etc/lab_vt/lab_vt.ini`:

```bash
openssl s_client -connect 127.0.0.1:8089 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
openssl s_client -connect 10.0.20.101:8088 </dev/null 2>/dev/null | openssl x509 -noout -fingerprint -sha256
```

First run, in this order:

```bash
# 1. List the hashes, without contacting VirusTotal or HEC
sudo -u svc_vt /usr/bin/python3 -I /usr/local/bin/vt_lookup.py --dry-run --limit 5
# 2. Five real lookups
sudo -u svc_vt /usr/bin/python3 -I /usr/local/bin/vt_lookup.py --limit 5
# 3. Seven days in the background. The "=" is required.
sudo systemd-run --collect --unit=vt-backfill --uid=svc_vt --gid=svc_vt /usr/bin/python3 -I /usr/local/bin/vt_lookup.py --earliest=-7d
# 4. Hourly schedule, after the backfill has finished
sudo systemctl daemon-reload
sudo systemctl enable --now lab-vt-lookup.timer
```

## 4. Verification

```bash
systemctl list-timers lab-vt-lookup.timer --no-pager
sudo journalctl -u lab-vt-lookup.service -n 5 --no-pager
```

A good run ends with a line that starts with `done checked=`.

**`VirusTotal - Verdict Summary`:** files by verdict and the time of the last check.

```spl
index=virustotal sourcetype="virustotal:file" vt_verdict=*
| stats dc(file_hash) as files max(_time) as last_check by vt_verdict
| convert ctime(last_check)
```

| Verdict | Meaning |
| --- | --- |
| `malicious` | 3 engines or more |
| `suspicious` | 1 or 2 engines, or only "suspicious" votes |
| `no_detections` | Scanned, nothing found. Not proof that the file is safe |
| `not_analyzed` | Known hash without engine results |
| `unknown` | VirusTotal does not know the hash |

## 5. Alerts

| Alert | Fires when | Schedule | Throttle |
| --- | --- | --- | --- |
| `DET-026` | A new `malicious` verdict arrives | Minute 23 | 5 hours per file |
| `DET-027` | A file with a `malicious` verdict is seen again in Sysmon | Minute 28 | 5 hours per host and file |

Both search the last 4 hours by **index time**. Late events are included, and a
missed run is covered by the next one. The throttle prevents repeats.
`suspicious` has a report instead of an alert, because one or two engines are often
a False Positive.

## 6. Acceptance results

| Test | Result |
| --- | --- |
| API key, with the EICAR hash | 66 engines |
| HEC token, default index | `Success`, code 0 |
| HEC token, another index | `Incorrect index`, code 7 |
| Script against mock servers, Python 3.9 and 3.13 | Passed: wrong certificate, HEC down, unknown hash, quota reached, daily cap, cache |
| Backfill, 7 days | 317 files in total, no errors in the backfill log |
| `no_detections` results without engine data | 0 |
| Hourly service | Finished, 79 of 79 hashes from cache, no lookups used |
| `DET-026` and `DET-027` | Both fired on 2026-12-27 with a labelled test event, since deleted |

## 7. Known limits

- Only files that Sysmon logs with a hash are checked.
- The hourly run looks back 24 hours. After a longer outage, run the script with `--earliest`.
- A verdict can change on VirusTotal while the cached one is still valid, up to 30 days.
- After a crash between sending and confirming, one result can appear twice.
- A renewed Splunk certificate stops the script until its fingerprint is updated.

## 8. Rollback

```bash
# SPLUNK01
sudo systemctl disable --now lab-vt-lookup.timer
sudo rm /etc/systemd/system/lab-vt-lookup.service /etc/systemd/system/lab-vt-lookup.timer
sudo systemctl daemon-reload
sudo rm /usr/local/bin/vt_lookup.py
sudo rm -r /etc/lab_vt
sudo userdel -r svc_vt
```

In Splunk: delete the two alerts, the report, the user `lab_svc_vt` and its token,
then move `lab_vt_reader` out of `etc/apps`. On IDX01, remove the HEC stanza first.
Remove the index stanza only if the results are no longer needed.

## 9. Open items

- The Splunk token of `lab_svc_vt` expires. Check the date in Settings > Tokens and replace it before then.
- On the first test, 2026-12-26 17:20, `DET-026` returned a result but no triggered alert was listed. The cause was not found. It fired correctly on 2026-12-27.
