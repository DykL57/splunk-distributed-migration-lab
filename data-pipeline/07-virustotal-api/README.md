# VirusTotal API integration: hash reputation in Splunk

A Python script takes the SHA256 hashes that Sysmon reports, looks them up in the
VirusTotal API and sends the verdicts back to Splunk over HEC. Two alerts then
connect a malicious hash to the host and the process.

Only hashes leave the lab: no files, no host names and no internal addresses.

## Data flow

```
Sysmon (3 Windows hosts) -> IDX01, index sysmon
        |
        |  search over REST 8089, token of a role that can read only sysmon
        v
vt_lookup.py on SPLUNK01  <->  VirusTotal API v3 (hash only)
        |
        |  HEC 8088, token that can write only to index virustotal
        v
IDX01, index virustotal -> DET-026, DET-027, review report
```

## Results

First full scan, 7 days of Sysmon data: 317 unique files, 316 with no detections
and one `suspicious`.

![Verdict summary: 316 files with no detections and 1 suspicious](screenshots/04-verdict-summary.png)

The suspicious file was `System.Management.Automation.ni.dll`, reported by one
engine (Cynet). Sysmon showed an unsigned .NET native image with an unchanged hash
for at least three weeks, loaded only by `powershell.exe` and `sdiagnhost.exe`.
Native images are
[usually regenerated on the device and cannot be signed](https://support.microsoft.com/en-gb/topic/mitigation-of-a-large-number-of-block-events-that-collect-in-the-mdatp-portal-0ca3b64c-2532-5239-94c6-8f01e3ac36d1).
It was closed as a False Positive, with no exclusion.

No real malicious file was found, so the alerts were tested with a labelled test
event, which was deleted afterwards:

![DET-026 and DET-027 in Triggered Alerts](screenshots/05-triggered-alerts.png)

## How it stays inside the free API

The public API allows 4 lookups a minute and 500 a day, and is not for business use.

| Mechanism | Setting |
| --- | --- |
| Rate limit | One lookup every 16 seconds |
| Daily cap | 400, so 100 stay free for manual lookups |
| Cache (SQLite) | Clear verdicts for 30 days, unclear ones for 7 days |
| Order of checks | Unsigned files, then user-writable paths, then the rarest |

Nothing is excluded by name or path, because malware can use the name of a
legitimate file.

## What I learned

- **Sorting decides what a quota buys.** The first version checked the most recent
  hashes first, and returned only Splunk's own binaries, which run all day.
- **"No detections" is not "clean", and "no data" is neither.** A hash that
  VirusTotal knows but no engine has scanned now gets its own verdict,
  `not_analyzed`. Hashes it does not know get `unknown`.
- **A cached verdict needs a second alert.** Each hash is looked up once in 30 days,
  so an alert on new verdicts alone would miss the same file on another host.
- **Save first, send second.** Each result is stored before it goes to HEC and is
  marked as sent only after HEC confirms it. An outage costs no lookups.

## Contents

```
script/        vt_lookup.py and its settings file
systemd/       Hourly service and timer
splunk/        Index, HEC input, reader role, alerts and report
screenshots/   Evidence
HANDOVER.md    Installation, verification, rollback, limits and open items
```

No API key or token is stored in this folder.
