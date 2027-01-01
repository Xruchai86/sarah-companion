# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Public lists: fixed HTTPS addresses, nothing of the own network in a request, no redirect, no cookie, nothing chosen by a user. Off until the owner
turns them on (updates.py). Left out of RC3: manual, release notes and nDPI names (read from web pages and a source file, they break with every change there)."""

import csv
import gzip
import hashlib
import http.client
import io
import json
import re
import ssl
import time
from collections import namedtuple
from datetime import datetime, timezone
from urllib.parse import urlsplit

from .events import check_id, clean
from .knowledge import techniques

DAY = 86400
PUBLIC = "*"
Spec = namedtuple("Spec", "label seconds on")
PUBLIC_SOURCES = {
    "kev": Spec("Ausgenutzte Lücken (CISA KEV)", DAY // 4, True),
    "epss": Spec("Lücken, die wahrscheinlich ausgenutzt werden (FIRST EPSS)", DAY, True),
    "attack": Spec("Angriffstechniken (MITRE ATT&CK)", 7 * DAY, True),
    "nvd": Spec("Alle bekannten Lücken (NVD)", DAY // 4, False),
}
PRIVATE_SOURCES = {
    "behavior": Spec("Was ein Gerät sonst tut", 3600, True),
    "experience": Spec("Deine Entscheidungen", 900, True),
    "custom": Spec("Eigene Notizen", 0, True),
}
ALL = {**PUBLIC_SOURCES, **PRIVATE_SOURCES}
URLS = {
    "kev": "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
    "attack": "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json",
    "epss": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
}
# a file larger than this is not what we asked for: (as it comes, unpacked), MiB
MOST = {"raw.githubusercontent.com": 128, "epss.empiricalsecurity.com": 32, "nvd.nist.gov": 128}
UNPACKED = 128
NVD = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-"
ALLOWED = {urlsplit(x).hostname for x in [NVD, *URLS.values()]}
CVE = re.compile(r"CVE-[0-9]{4}-[0-9]{4,19}")


def sha(b):
    return hashlib.sha256(b).hexdigest()


DAY_FILE = re.compile(
    r"(?:(?:https://epss\.empiricalsecurity\.com)?/)?(epss_scores-\d{4}-\d\d-\d\d\.csv\.gz)"
)


def fetch(url, etag="", stop=None):
    """No proxy, cookies, site ID, credentials or user-controlled target. The only redirect followed: EPSS names the file of the day, same host."""
    u = urlsplit(url)
    if u.scheme != "https" or u.netloc not in ALLOWED or u.query or u.fragment:
        raise ValueError("destination")
    conn = http.client.HTTPSConnection(
        u.hostname, timeout=25, context=ssl.create_default_context()
    )
    headers = {"User-Agent": "sc-manager", "Accept-Encoding": "identity"}
    if etag and len(etag) < 400 and not re.search(r"[\r\n]", etag):
        headers["If-None-Match"] = etag
    try:
        until = time.monotonic() + 180
        conn.request("GET", u.path, headers=headers)
        res = conn.getresponse()
        if res.status == 304 and etag:
            return None, etag
        if res.status == 302 and url == URLS["epss"]:
            day = DAY_FILE.fullmatch(res.getheader("Location", ""))
            if day:
                return fetch(f"https://{u.hostname}/{day[1]}", etag, stop)
        if res.status == 404:
            raise FileNotFoundError("absent feed")
        if res.status != 200:
            raise OSError("unexpected HTTP status " + str(res.status))
        out = io.BytesIO()
        while True:
            if stop and stop.is_set():
                raise InterruptedError()
            if time.monotonic() > until:
                raise TimeoutError()
            piece = res.read1(131072)
            if not piece:
                break
            if out.tell() + len(piece) > MOST[u.hostname] * 1024**2:
                raise ValueError("download size limit")
            out.write(piece)
        if (
            res.getheader("Content-Length")
            and int(res.getheader("Content-Length")) != out.tell()
        ):
            raise ValueError("incomplete download")
        return out.getvalue(), res.getheader("ETag", "")
    finally:
        conn.close()


def expanded(blob):
    with gzip.GzipFile(fileobj=io.BytesIO(blob)) as stream:
        raw = stream.read(UNPACKED * 1024**2 + 1)
    if len(raw) > UNPACKED * 1024**2:
        raise ValueError("expanded size limit")
    return raw


def doc(key, title, text, version="", drop=False):
    key = check_id(key)
    title = clean(title, 150)
    text = clean(text, 2000)
    if not title or not text:
        raise ValueError("empty record")
    return (key, title, text, clean(version, 80), drop)


def utcdate(s):
    v = datetime.fromisoformat(s.replace("Z", "+00:00"))
    if not v.tzinfo:
        v = v.replace(tzinfo=timezone.utc)
    return v.astimezone(timezone.utc).isoformat(timespec="microseconds")


def cve_id(s):
    if not CVE.fullmatch(s):
        raise ValueError("CVE ID")
    return s


def parse(key, raw):
    import ijson

    if key == "epss":
        data = io.TextIOWrapper(io.BytesIO(expanded(raw)), encoding="utf-8-sig")
        head = data.readline()
        match = re.search(r"score_date:([0-9-]+)", head)
        if not match:
            raise ValueError("EPSS date")
        stamp = utcdate(match[1][:10])
        for r in csv.DictReader(data):
            cid = cve_id(r["cve"])
            prob = float(r["epss"])
            pctl = float(r["percentile"])
            if not (0 <= prob <= 1 and 0 <= pctl <= 1):
                raise ValueError("EPSS values")
            # the upper tenth: the rest says nothing, and every value changes every day
            if pctl < 0.9:
                continue
            yield doc(
                cid,
                cid + " · FIRST EPSS",
                f"EPSS {prob:.6f}, Perzentil {pctl:.6f}. Keine Aussage über lokale Betroffenheit.",
                stamp,
            )
    elif key == "kev":
        data = json.loads(raw)
        if data["count"] != len(data["vulnerabilities"]):
            raise ValueError("KEV count")
        for r in data["vulnerabilities"]:
            cid = cve_id(r["cveID"])
            yield doc(
                cid,
                cid + " · CISA KEV",
                "Aktive Ausnutzung dokumentiert. "
                + r["vendorProject"]
                + " "
                + r["product"]
                + " · "
                + r["shortDescription"]
                + " "
                + r["requiredAction"],
                utcdate(data["dateReleased"]),
            )
    elif key == "attack":
        for ref, title, text, version, gone in techniques(
            ijson.items(io.BytesIO(raw), "objects.item")
        ):
            yield doc(ref, title, text, utcdate(version), gone)
    elif key == "nvd":
        expected = None
        count = 0

        def events():
            nonlocal expected
            stream = io.BytesIO(raw) if isinstance(raw, bytes) else raw
            for full, event, value in ijson.parse(stream):
                if full == "totalResults" and event == "number":
                    expected = int(value)
                yield full, event, value

        for item in ijson.items(events(), "vulnerabilities.item"):
            c = item["cve"]
            cid = cve_id(c["id"])
            version = utcdate(c["lastModified"])
            rejected = c.get("vulnStatus", "").lower() == "rejected"
            desc = next(
                (
                    x["value"]
                    for lang in ("de", "en")
                    for x in c.get("descriptions", [])
                    if x.get("lang") == lang
                ),
                "Keine deutsche oder englische Beschreibung",
            )
            yield doc(cid, cid, desc, version, rejected)
            count += 1
        if expected is not None and count != int(expected):
            raise ValueError("NVD count")
    else:
        raise ValueError("unknown source")


class Download:
    """Fresh manifest published together with the successfully validated revision."""

    def __init__(self, get, previous, now, force):
        self.get = get
        self.prev = previous
        self.manifest = {}
        self.now = now
        self.force = force
        self.changed = False

    def read(self, url):
        prior = self.prev.get(url, {})
        raw, tag = self.get(url, "" if self.force else prior.get("etag", ""))
        if raw is None:
            if not prior:
                raise ValueError("unexpected not modified")
            self.manifest[url] = prior
            return None
        h = sha(raw)
        self.manifest[url] = {"sha256": h, "etag": tag}
        if not self.force and h == prior.get("sha256"):
            return None
        self.changed = True
        return raw

    def nvd(self):
        manifest = self.prev.copy()
        stamp = datetime.fromtimestamp(self.now, timezone.utc)
        check_all = (
            self.force
            or "_checked" not in self.prev
            or self.now - self.prev["_checked"] >= DAY
        )
        parts = ["modified"]
        if check_all:
            parts.extend(str(y) for y in range(2002, stamp.year + 1))
        for part in parts:
            base = NVD + part
            try:
                meta, _ = self.get(base + ".meta", "")
            except FileNotFoundError:
                if part == str(stamp.year) and part not in manifest:
                    continue
                raise
            m = re.search(rb"(?im)^sha256:\s*([0-9a-f]{64})\s*$", meta)
            if not m:
                raise ValueError("NVD metadata")
            expected = m[1].decode().lower()
            if not self.force and manifest.get(part) == expected:
                continue
            raw, _ = self.get(base + ".json.gz", "")
            # Never materialize an entire uncompressed annual NVD file.
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
                checksum = hashlib.sha256()
                while chunk := stream.read(1024**2):
                    if stream.tell() > 2 * 1024**3:
                        raise ValueError("expanded size limit")
                    checksum.update(chunk)
                if checksum.hexdigest() != expected:
                    raise ValueError("NVD checksum")
                stream.seek(0)
                self.changed = True
                yield from parse("nvd", stream)
            manifest[part] = expected
            del raw, stream
        if check_all:
            manifest["_checked"] = self.now
        self.manifest = manifest

    def rows(self, key):
        if key == "nvd":
            yield from self.nvd()
        else:
            raw = self.read(URLS[key])
            if raw is not None:
                yield from parse(key, raw)
