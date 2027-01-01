# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""What the engine takes as an event (feed.py makes them): known fields only, short, without secrets, links and control characters."""

import hashlib
import json
import math
import re

FIELDS = {
    "firewall": "action src_ip dest_ip dest_port count targets ports",
    "suricata": "signature_id signature severity category action src_ip dest_ip dest_port proto host count peers cve technique",
    "virus": "signature action src_ip dest_ip host count",
}
def check_id(value):
    if not isinstance(value, str) or not re.fullmatch("[a-zA-Z0-9._:-]{1,128}", value):
        raise ValueError("invalid identifier")
    return value


def clean(value, n=120):
    if type(value) not in (str, int, float, bool):
        raise ValueError("scalar required")
    if type(value) is float and not math.isfinite(value):
        raise ValueError("nonfinite")
    text = " ".join(str(value).split())
    text = re.sub(
        r"(?i)\b(?:password|passwd|passwort|api[_-]?key|token|secret|authorization)\s*[:=]\s*(?:bearer\s+|basic\s+)?[^\s,;]+",
        "[redacted]",
        text,
    )
    text = re.sub(r"(?i)\b(?:bearer|basic)\s+[\w.~/+=-]{6,}", "[redacted]", text)
    text = re.sub(r"(?i)\bhttps?://\S+", "[url]", text)
    return re.sub(r"[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069]", "", text)[:n]


def digest(data):
    return hashlib.sha256(
        json.dumps(data, sort_keys=True, ensure_ascii=False).encode()
    ).hexdigest()


def normalize(item):
    source = item["source"]
    if source not in FIELDS:
        raise ValueError("unknown source")
    fields = item["fields"]
    if not isinstance(fields, dict):
        raise ValueError("fields")
    attrs = {
        k: clean(fields[k]) for k in FIELDS[source].split() if fields.get(k) is not None
    }
    attrs = {k: v for k, v in attrs.items() if v}
    if not attrs:
        raise ValueError("missing normalized fields")
    score = item["score"]
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("score")
    # The producer supplies the asset identity; never infer a tenant from a payload.
    asset = check_id(item["asset"])
    title = clean(
        item.get("title") or attrs.get("signature") or source,
        140,
    )
    return dict(
        source=source,
        uid=check_id(item["id"]),
        asset=asset,
        score=score,
        title=title,
        attrs=attrs,
        observed=clean(item.get("observed", ""), 40),
        # the same finding on the same device, whoever is at the other end
        fingerprint=digest([asset, source, attrs.get("signature_id") or title, attrs.get("action")]),
    )


LEVELS = (
    (20, "Protokollieren"),
    (40, "Beobachten"),
    (60, "Erweiterte Analyse"),
    (80, "Administrator informieren"),
    (100, "Blockierung empfehlen"),
)


def reaction(score):
    if type(score) is not int or not 0 <= score <= 100:
        raise ValueError("score")
    return next(label for limit, label in LEVELS if score <= limit)
