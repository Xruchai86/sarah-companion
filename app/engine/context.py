# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""What the model gets to read about a case: whole examples are dropped until it fits, never the ends of a connection."""

import json

from .events import digest
from .vault import links, lookup_extra

ESSENTIAL = (
    "action",
    "src_ip",
    "dest_ip",
    "dest_port",
    "signature_id",
    "proto",
    "cve",
    "technique",
    "count",
)


def reference(doc):
    return dict(
        ref=doc["ref"],
        title=doc["title"],
        version=doc["version"],
        **({"stale": doc["stale"]} if "stale" in doc else {}),
        excerpt_digest=digest(doc["text"]),
    )


def build(db, site, ctx, now=None):
    samples = ctx["signals"]
    ids = set(links(ctx))
    # an exact hit (this CVE, this device) goes before one that only shares a word
    docs = sorted(lookup_extra(db, site, ctx, now), key=lambda d: d["ref"] not in ids)[:4]
    allowed = (
        "asset",
        "count",
        "sources",
        "baseline",
        "history",
        "previous_false_positives",
        "score",
        "reaction",
    )
    msg = {k: ctx[k] for k in allowed}
    msg.update(
        signals=[
            {k: s[k] for k in ("uid", "observed", "source", "title", "score", "attrs")}
            for s in samples
        ],
        history=ctx["history"][:3],
        knowledge=docs,
    )
    return msg


def budget(msg, ctx_len):
    # This is a conservative byte cap, not the tokenizer. Leave room for output and instructions.
    cap = min(16000, ctx_len - 1700)

    def fits():
        return (
            len(json.dumps(msg, ensure_ascii=False, separators=(",", ":")).encode())
            <= cap
        )

    while not fits():
        if len(msg["signals"]) > 2:
            msg["signals"].pop()
        elif len(msg["knowledge"]) > 1:
            msg["knowledge"].pop()
        elif msg["history"]:
            msg["history"].pop()
        else:
            break
    for s in reversed(msg["signals"]):
        if fits():
            break
        s["attrs"] = {k: v for k, v in s["attrs"].items() if k in ESSENTIAL}
        s["title"] = s["title"][:45]
    if not fits() and len(msg["signals"]) > 1:
        msg["signals"].pop()
    if not fits():
        msg["knowledge"].clear()
    if not fits():
        msg.pop("previous_false_positives", None)
    if not fits():
        msg["signals"][0]["title"] = ""
    if not fits():
        raise ValueError("prompt exceeds budget")
    return msg
