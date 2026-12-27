#!/usr/bin/python3
"""Look up SHA256 hashes seen in Splunk (Sysmon) in VirusTotal and send the
verdicts back to Splunk over HEC.

Only hashes leave the lab: no files, no host names, no internal addresses.
Standard library only. Settings: /etc/lab_vt/lab_vt.ini. Secrets: separate files.
"""
import argparse
import configparser
import fcntl
import hashlib
import http.client
import json
import logging
import re
import socket
import sqlite3
import ssl
import sys
import time
import urllib.parse
from datetime import datetime, timezone

log = logging.getLogger("lab_vt")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
DAY = 86400

# Order of checks: unsigned files, then user-writable paths, then the rest.
# Inside each group the rarest file comes first. Nothing is excluded by name or
# path, because malware can use the name of a legitimate file.
SPL = r"""search index=sysmon SHA256
| rex field=_raw "SHA256=(?<sha256>[A-Fa-f0-9]{64})"
| rex field=_raw "<Data Name='(?:ImageLoaded|TargetFilename)'>(?<other_path>[^<]+)"
| rex field=_raw "<Data Name='Image'>(?<image>[^<]+)"
| rex field=_raw "<Data Name='Signed'>(?<signed>[^<]+)"
| eval sha256=lower(sha256), path=coalesce(other_path, image)
| eval priority=case(signed="false", 2, match(path, "(?i)\\\\(Users|ProgramData|Temp)\\\\"), 1, true(), 0)
| where isnotnull(sha256)
| stats count max(priority) as priority values(host) as hosts values(path) as paths by sha256
| eval hosts=mvjoin(mvindex(hosts,0,9),"|"), paths=mvjoin(mvindex(paths,0,4),"|")
| sort 0 -priority +count"""


class StopRun(Exception):
    """Stop the run; everything already stored is kept for the next one."""


def read_secret(path):
    with open(path, encoding="utf-8") as handle:
        value = handle.read().strip()
    if not value:
        raise StopRun(f"secret file is empty: {path}")
    return value


def pinned_request(url, fingerprint, method, path, headers, body, timeout=120):
    """HTTPS request to a Splunk server with a self-signed certificate.

    The certificate must match the stored SHA256 fingerprint. The check happens
    before anything is sent, so a token never reaches an unknown server.
    """
    target = urllib.parse.urlsplit(url)
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE  # replaced by the fingerprint check below
    conn = http.client.HTTPSConnection(
        target.hostname, target.port, context=context, timeout=timeout)
    try:
        conn.connect()
        actual = hashlib.sha256(conn.sock.getpeercert(binary_form=True)).hexdigest()
        if actual != fingerprint.replace(":", "").strip().lower():
            raise StopRun(f"certificate of {target.netloc} does not match the config")
        conn.request(method, path, body=body, headers=headers)
        response = conn.getresponse()
        return response.status, response.read()
    finally:
        conn.close()


class Store:
    """SQLite file: results cache, daily quota counter, time of the last call."""

    def __init__(self, path):
        self.db = sqlite3.connect(path)
        self.db.executescript("""
            CREATE TABLE IF NOT EXISTS result (
                sha256 TEXT PRIMARY KEY, checked_at REAL, found INTEGER,
                event TEXT, sent INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS quota (day TEXT PRIMARY KEY, used INTEGER);
            CREATE TABLE IF NOT EXISTS state (key TEXT PRIMARY KEY, value REAL);
        """)

    def is_fresh(self, sha256, found_days, unknown_days):
        row = self.db.execute(
            "SELECT checked_at, found FROM result WHERE sha256=?", (sha256,)).fetchone()
        if not row:
            return False
        return time.time() - row[0] < (found_days if row[1] else unknown_days) * DAY

    @staticmethod
    def today():
        # The VirusTotal daily quota resets at 00:00 UTC.
        return datetime.now(timezone.utc).strftime("%Y-%m-%d")

    def used_today(self):
        row = self.db.execute(
            "SELECT used FROM quota WHERE day=?", (self.today(),)).fetchone()
        return row[0] if row else 0

    def last_call(self):
        row = self.db.execute("SELECT value FROM state WHERE key='last_call'").fetchone()
        return row[0] if row else 0

    def count_call(self):
        """Count the call before it is made, so a crash cannot hide a used lookup."""
        with self.db:
            self.db.execute("INSERT OR IGNORE INTO quota VALUES (?, 0)", (self.today(),))
            self.db.execute("UPDATE quota SET used=used+1 WHERE day=?", (self.today(),))
            self.db.execute(
                "INSERT OR REPLACE INTO state VALUES ('last_call', ?)", (time.time(),))

    def save(self, sha256, found, event):
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO result VALUES (?, ?, ?, ?, 0)",
                (sha256, event["time"], int(found), json.dumps(event)))

    def unsent(self):
        return self.db.execute(
            "SELECT sha256, event FROM result WHERE sent=0 ORDER BY checked_at").fetchall()

    def mark_sent(self, sha256):
        with self.db:
            self.db.execute("UPDATE result SET sent=1 WHERE sha256=?", (sha256,))


def get_hashes(cfg, token, earliest):
    body = urllib.parse.urlencode({
        "search": SPL, "earliest_time": earliest, "latest_time": "now",
        "exec_mode": "oneshot", "output_mode": "json", "count": 0})
    status, raw = pinned_request(
        cfg["url"], cfg["fingerprint"], "POST", "/services/search/jobs",
        {"Authorization": f"Bearer {token}",
         "Content-Type": "application/x-www-form-urlencoded"}, body)
    if status != 200:
        raise StopRun(f"Splunk search failed: HTTP {status} {raw[:200]!r}")
    answer = json.loads(raw)
    for message in answer.get("messages", []):
        log.warning("Splunk: %s", message.get("text"))
    return [row for row in answer.get("results", [])
            if SHA256_RE.match(row.get("sha256", ""))]


def vt_file(url, key, sha256):
    """Return the file attributes, or None when VirusTotal does not know the hash."""
    target = urllib.parse.urlsplit(url)
    connection = (http.client.HTTPSConnection if target.scheme == "https"
                  else http.client.HTTPConnection)
    conn = connection(target.hostname, target.port, timeout=30)
    try:
        conn.request("GET", f"/api/v3/files/{sha256}", headers={"x-apikey": key})
        response = conn.getresponse()
        raw = response.read()
    finally:
        conn.close()
    if response.status == 200:
        return json.loads(raw)["data"]["attributes"]
    if response.status == 404:
        return None
    if response.status == 429:
        raise StopRun("VirusTotal quota reached (HTTP 429); the next run continues")
    if response.status in (401, 403):
        raise StopRun(f"VirusTotal rejected the API key (HTTP {response.status})")
    raise StopRun(f"VirusTotal returned HTTP {response.status}")


def build_event(row, attributes, malicious_min):
    result = {"file_hash": row["sha256"], "vt_found": attributes is not None}
    if attributes is None:
        result["vt_verdict"] = "unknown"
    else:
        stats = attributes.get("last_analysis_stats", {})
        for name in ("malicious", "suspicious", "harmless", "undetected"):
            result[f"vt_{name}"] = stats.get(name, 0)
        if result["vt_malicious"] >= malicious_min:
            result["vt_verdict"] = "malicious"
        elif result["vt_malicious"] or result["vt_suspicious"]:
            result["vt_verdict"] = "suspicious"
        elif result["vt_harmless"] + result["vt_undetected"] == 0:
            result["vt_verdict"] = "not_analyzed"  # known hash, but no engine result
        else:
            result["vt_verdict"] = "no_detections"
        result["vt_engines"] = sorted(
            name for name, answer in (attributes.get("last_analysis_results") or {}).items()
            if answer.get("category") in ("malicious", "suspicious")) or None
        result["vt_file_name"] = attributes.get("meaningful_name")
        result["vt_file_type"] = attributes.get("type_description")
        result["vt_threat_label"] = attributes.get(
            "popular_threat_classification", {}).get("suggested_threat_label")
        result["vt_last_analysis"] = attributes.get("last_analysis_date")
    result["vt_link"] = f"https://www.virustotal.com/gui/file/{row['sha256']}"
    # Lab context, taken from Splunk. It is sent to Splunk only, never to VirusTotal.
    result["seen_hosts"] = [h for h in row.get("hosts", "").split("|") if h]
    result["seen_paths"] = [p for p in row.get("paths", "").split("|") if p]
    result["seen_count"] = int(row.get("count", 0))
    return {"time": time.time(), "host": socket.gethostname().split(".")[0],
            "event": {k: v for k, v in result.items() if v is not None}}


def send_pending(cfg, token, store):
    """Send every stored result Splunk has not confirmed yet."""
    sent = 0
    for sha256, event in store.unsent():
        status, raw = pinned_request(
            cfg["url"], cfg["fingerprint"], "POST", "/services/collector/event",
            {"Authorization": f"Splunk {token}", "Content-Type": "application/json"},
            event, timeout=30)
        if status != 200:
            raise StopRun(f"HEC refused the event: HTTP {status} {raw[:200]!r}")
        store.mark_sent(sha256)
        sent += 1
    return sent


def run(args):
    config = configparser.ConfigParser(interpolation=None)
    if not config.read(args.config):
        raise StopRun(f"cannot read config: {args.config}")
    vt, splunk, hec = config["virustotal"], config["splunk"], config["hec"]

    lock = open(vt["state_db"] + ".lock", "w")
    try:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        raise StopRun("another run is still active") from None

    store = Store(vt["state_db"])
    rows = get_hashes(splunk, read_secret(splunk["token_file"]),
                      args.earliest or splunk["earliest"])
    todo = [r for r in rows if not store.is_fresh(
        r["sha256"], vt.getint("recheck_found_days"), vt.getint("recheck_unknown_days"))]
    left = max(0, vt.getint("daily_cap") - store.used_today())
    batch = todo[:left if args.limit is None else min(left, args.limit)]
    log.info("hashes=%d cached=%d to_check=%d quota_left=%d this_run=%d",
             len(rows), len(rows) - len(todo), len(todo), left, len(batch))
    if args.dry_run:
        for row in batch:
            log.info("would check %s %s", row["sha256"], row.get("paths", ""))
        return

    hec_token = read_secret(hec["token_file"])
    sent = send_pending(hec, hec_token, store)  # leftovers from a failed run
    if sent:
        log.info("sent %d results left from an earlier run", sent)

    key = read_secret(vt["key_file"]) if batch else None
    totals = {}
    for row in batch:
        wait = store.last_call() + vt.getfloat("seconds_between_calls") - time.time()
        if wait > 0:
            time.sleep(min(wait, vt.getfloat("seconds_between_calls")))
        store.count_call()
        attributes = vt_file(vt["url"], key, row["sha256"])
        event = build_event(row, attributes, vt.getint("malicious_min"))
        verdict = event["event"]["vt_verdict"]
        # Only clear verdicts keep the long cache time; the rest are checked again sooner.
        store.save(row["sha256"], verdict in ("malicious", "no_detections"), event)
        send_pending(hec, hec_token, store)
        totals[verdict] = totals.get(verdict, 0) + 1
        log.info("%s %s malicious=%s", row["sha256"], verdict,
                 event["event"].get("vt_malicious", "-"))
    log.info("done checked=%d used_today=%d verdicts=%s",
             len(batch), store.used_today(), json.dumps(totals))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config", default="/etc/lab_vt/lab_vt.ini")
    parser.add_argument("--earliest", help="search window, written with =, for example --earliest=-7d")
    parser.add_argument("--limit", type=int, help="maximum lookups in this run")
    parser.add_argument("--dry-run", action="store_true",
                        help="list the hashes without contacting VirusTotal or HEC")
    args = parser.parse_args()
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s",
                        stream=sys.stdout)
    try:
        run(args)
    except StopRun as error:
        log.error("%s", error)
        return 1
    except (OSError, ssl.SSLError, http.client.HTTPException) as error:
        log.error("%s: %s", type(error).__name__, error)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
