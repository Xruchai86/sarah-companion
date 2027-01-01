# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Words of a text for the search, and the techniques out of the public ATT&CK file."""

import re
def tokens(text):
    return sorted(
        {v.rstrip(".:/-") for v in re.findall(r"[\w][\w.:/-]{1,127}", text.lower())}
        - {
            "und",
            "der",
            "die",
            "das",
            "mit",
            "für",
            "the",
            "and",
            "von",
            "des",
            "den",
            "auf",
            "eine",
            "ein",
            "ist",
            "bei",
            "aus",
            "dem",
        }
    )


def techniques(objects):
    """MITRE STIX objects -> (id, title, text, version, withdrawn)"""
    for x in objects:
        if x.get("type") != "attack-pattern":
            continue
        ref = next(
            (
                r.get("external_id")
                for r in x.get("external_references", [])
                if r.get("source_name") == "mitre-attack"
            ),
            None,
        )
        gone = bool(x.get("revoked") or x.get("x_mitre_deprecated"))
        if ref and (gone or x.get("description")):
            yield (
                ref,
                "Widerrufen" if gone else x["name"],
                "Widerrufen" if gone else x["description"],
                x.get("modified", ""),
                gone,
            )


def excerpt(text, terms):
    if len(text) <= 250:
        return text
    positions = [text.lower().find(w) for w in terms]
    found = [p for p in positions if p >= 0]
    start = max(0, min(found) - 65) if found else 0
    return text[start : start + 250]
