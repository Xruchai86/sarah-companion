# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Events for the engine out of the logs that are stored anyway (analyzer.py). Not every connection: only what Suricata and the virus check reported, summed up per
device and ten minutes, and a device that runs into very many blocked targets or ports. The value of each comes from the fixed table here."""

import ipaddress
import re

from .events import check_id, digest

STEP, BACK, LATE, MOST = 600, 86400, 3600, 300  # s; s it looks back after a pause; s for lines that come late; events per look
VALUE = {1: 70, 2: 50, 3: 30}
INSIDE = "^(10[.]|192[.]168[.]|172[.](1[6-9]|2[0-9]|3[01])[.]|f[cd]|fe80)"
THREAT = """SELECT CAST(floor(t/600) AS BIGINT) b,type,src,dst,mode(dport),any_value(proto),sid,sig,min(sev),action,any_value(cat),any_value(host),COUNT(*) n,max(t),
  any_value(json_extract_string(raw,'$.alert.metadata.cve[0]')),any_value(json_extract_string(raw,'$.alert.metadata.mitre_technique_id[0]'))
  FROM eve WHERE site=? AND type IN ('alert','drop','virus') AND t>=? AND t<? AND sig IS NOT NULL
  GROUP BY b,type,src,dst,sid,sig,action ORDER BY min(sev) NULLS LAST,n DESC LIMIT 3000"""
WALL = """SELECT CAST(floor(t/600) AS BIGINT) b,src,COUNT(*) n,COUNT(DISTINCT dst) d,COUNT(DISTINCT dport) p,mode(dst),mode(dport),max(t)
  FROM fw WHERE site=? AND t>=? AND t<? AND action IN ('block','reject') AND regexp_matches(src,?) GROUP BY b,src HAVING d>=60 OR p>=30 ORDER BY n DESC LIMIT 100"""


def inside(a):
    try:
        return ipaddress.ip_address(str(a)).is_private
    except ValueError:
        return False


def threats(rows):
    """one event per device, finding and ten minutes, however many other ends it had"""
    out = {}
    for b, kind, src, dst, port, proto, sid, sig, sev, action, cat, host, n, t, cve, tech in rows:
        asset = src if inside(src) else dst if inside(dst) else src or dst
        what = "virus" if kind == "virus" else "suricata"
        stopped = kind == "drop" or str(action).startswith("block")
        key = (b, asset, what, sid or sig, stopped)
        if key in out:
            out[key]["n"] += n
            out[key]["peers"] += 1
            continue
        score = 65 if what == "virus" else max(10, VALUE.get(sev, 20) - (15 if stopped else 0))
        cve = re.fullmatch(r"CVE[-_](\d{4})[-_](\d{4,19})", str(cve or "").upper())
        tech = re.fullmatch(r"T\d{4}(?:[._]\d{3})?", str(tech or "").upper())
        out[key] = dict(
            b=b, asset=asset, source=what, score=score, n=n, peers=1, t=t, title=sig,
            fields=dict(
                signature_id=sid, signature=sig, severity=sev, category=cat,
                action="blocked" if stopped else "allowed",
                src_ip=src, dest_ip=dst, dest_port=port, proto=proto, host=host,
                cve=cve and "CVE-%s-%s" % cve.groups(),
                technique=tech and tech[0].replace("_", "."),
            ),
        )  # fmt: skip
    return list(out.items())


def walls(rows):
    for b, src, n, d, p, dst, port, t in rows:
        yield (b, src, "firewall", "many"), dict(
            b=b, asset=src, source="firewall", score=55 if d >= 500 or p >= 200 else 45, n=n, peers=d, t=t,
            title="Sehr viele gesperrte Verbindungen von einem Gerät",
            fields=dict(action="blocked", src_ip=src, dest_ip=dst, dest_port=port, targets=d, ports=p),
        )  # fmt: skip


def look(query, site, marker, now):
    """query(sql, values) -> rows. (events, new marker) of the complete ten minutes since the last look; the last hour is looked at again for late lines"""
    end = int((now - 60) // STEP) * STEP
    try:
        last = int(marker)
    except (TypeError, ValueError):
        last = end - LATE
    if last >= end:
        return None
    start = max(min(last, end) - LATE, end - BACK)
    events = []
    for key, x in threats(query(THREAT, [site, start, end])) + list(
        walls(query(WALL, [site, start, end, INSIDE]))
    ):
        try:
            check_id(x["asset"])
        except ValueError:
            continue
        events.append(
            dict(
                id=digest([str(k) for k in key])[:32],
                source=x["source"],
                asset=x["asset"],
                score=x["score"],
                title=x["title"],
                observed=str(int(x["t"])),
                fields=dict(
                    {k: v for k, v in x["fields"].items() if v is not None},
                    count=x["n"],
                    peers=x["peers"],
                ),
            )
        )
    events.sort(key=lambda e: -e["score"])
    return events[:MOST], str(end)
