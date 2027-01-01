# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Where the knowledge lies: each list with its last three states, so a bad one can be taken back. A new state is prepared aside and put in place as a whole."""

import json
import re

from .events import check_id, digest
from .knowledge import excerpt, tokens
from .sources import ALL, DAY, PUBLIC, PUBLIC_SOURCES

DDL = """
CREATE TABLE IF NOT EXISTS km_sources(scope VARCHAR,src VARCHAR,enabled BOOLEAN,period INTEGER,
 due DOUBLE DEFAULT 0, success DOUBLE DEFAULT 0, generation BIGINT DEFAULT 0, manifest VARCHAR DEFAULT '{}',
 fault VARCHAR DEFAULT '',failures INTEGER DEFAULT 0, amount BIGINT DEFAULT 0,paused BOOLEAN DEFAULT false,requested BIGINT DEFAULT 0,
 PRIMARY KEY(scope,src));

CREATE TABLE IF NOT EXISTS km_data(scope VARCHAR,src VARCHAR,ref VARCHAR,title VARCHAR,body VARCHAR,rev VARCHAR,
 fingerprint VARCHAR,terms VARCHAR[],PRIMARY KEY(scope,src,ref));
CREATE TABLE IF NOT EXISTS km_undo(scope VARCHAR,src VARCHAR,g BIGINT,ref VARCHAR,title VARCHAR,body VARCHAR,rev VARCHAR,
 fingerprint VARCHAR,terms VARCHAR[]);
CREATE TABLE IF NOT EXISTS km_versions(scope VARCHAR,src VARCHAR,g BIGINT,stamp DOUBLE,actor VARCHAR,action VARCHAR,
 changed BIGINT,previous VARCHAR, PRIMARY KEY(scope,src,g));
CREATE TABLE IF NOT EXISTS km_review(site VARCHAR,cid VARCHAR,reason VARCHAR,stamp DOUBLE,PRIMARY KEY(site,cid));
CREATE TABLE IF NOT EXISTS km_link(site VARCHAR,cid VARCHAR,ref VARCHAR);
CREATE TABLE IF NOT EXISTS km_options(name VARCHAR PRIMARY KEY,setting VARCHAR);
"""
PRIVATE_TABLES = (
    "km_sources",
    "km_data",
    "km_undo",
    "km_versions",
)
CASE_TABLES = ("km_review", "km_link")
HIGH_VOLUME = {"nvd", "epss", "kev"}


def scope_for(site, src):
    check_id(site)
    if src not in ALL:
        raise ValueError("source")
    return PUBLIC if src in PUBLIC_SOURCES else site


def links(ctx):
    asset = ctx["asset"]
    refs = {"behavior:" + asset, "custom:" + asset}
    refs.update("experience:" + cid for cid in ctx.get("previous_false_positives", []))
    for row in ctx["signals"]:
        a = row["attrs"]
        if val := a.get("technique"):
            refs.add("attack:" + val.upper())
        for cid in re.findall(
            r"\bCVE-\d{4}-\d{4,19}\b",
            (row["title"] + " " + " ".join(a.values())).upper(),
        ):
            refs.update(src + ":" + cid for src in ("nvd", "kev", "epss"))
        for m in re.findall(r"\bT\d{4}(?:\.\d{3})?\b", row["title"].upper()):
            refs.add("attack:" + m)
    for k in ("references", "deep_references"):
        refs.update(x["ref"] for x in ctx.get(k, []))
    return sorted(refs)


def init_stage(db):
    db.execute("DROP TABLE IF EXISTS temp.km_stage")
    db.execute(
        "CREATE TEMP TABLE km_stage(ref VARCHAR,title VARCHAR,body VARCHAR,rev VARCHAR,fingerprint VARCHAR,terms VARCHAR[],gone BOOLEAN)"
    )


def stage(db, source, rows, stop):
    batch = []
    count = 0

    def flush():
        db.execute(
            """INSERT INTO km_stage SELECT j->>'ref',j->>'title',j->>'body',j->>'rev',j->>'hash',
            (j->'terms')::VARCHAR[],(j->>'gone')::BOOLEAN FROM (SELECT unnest(from_json(?,'["JSON"]')) j)""",
            ["[" + ",".join(batch) + "]"],  # one text: a list as a parameter takes seconds for 2000 rows
        )
        batch.clear()

    for key, title, text, rev, gone in rows:
        if stop.is_set():
            raise InterruptedError()
        count += 1
        if count > 2000000:
            raise ValueError("record limit")
        terms = [] if source in HIGH_VOLUME else tokens(key + " " + title + " " + text)
        # Exclude feed-wide dates from semantic comparisons (daily EPSS / KEV).
        # Retain NVD withdrawals so an older annual file cannot reintroduce a CVE.
        if source == "nvd" and gone:
            title = text = ""
            gone = False
            fp = "REJECTED"
        else:
            fp = digest(
                [title, text]
                if source in ("kev", "epss", "nvd", "behavior", "custom")
                else [title, text, rev]
            )
        batch.append(
            json.dumps(
                dict(
                    ref=source + ":" + key,
                    title=title,
                    body=text,
                    rev=rev,
                    hash=fp,
                    terms=terms,
                    gone=gone,
                ),
                ensure_ascii=False,
            )
        )
        if len(batch) >= 2000:
            flush()
    if batch:
        flush()
    return count


def enqueue_changes(db, scope, src, gen, now):
    if src in ("experience", "behavior", "epss"):  # change all the time
        return
    db.execute(
        """INSERT OR REPLACE INTO km_review
        SELECT DISTINCT l.site,l.cid,?,? FROM km_link l JOIN delta d ON d.ref=l.ref
        JOIN cases c ON c.site=l.site AND c.cid=l.cid
        WHERE (?='*' OR l.site=?) AND (c.state IN ('done','running','failed') OR (c.state='queued' AND c.quick IS NOT NULL))
          AND c.stamp>=?""",
        [src + "@" + str(gen), now, scope, scope, now - 30 * DAY],
    )


def publish(
    db, scope, src, manifest, when, actor, action="sync", replace=True, expected=None
):
    """Call inside a transaction. Store the inverse delta of the latest three generations."""
    state = db.execute(
        "SELECT generation,manifest,period,amount FROM km_sources WHERE scope=? AND src=?",
        [scope, src],
    ).fetchone()
    if state is None:
        raise ValueError("scope missing")
    g, previous, period, total = state
    if expected is not None and g != expected:
        raise ValueError("generation changed")
    db.execute("DROP TABLE IF EXISTS temp.delta")
    db.execute("DROP TABLE IF EXISTS temp.candidates")
    db.execute("""CREATE TEMP TABLE candidates AS SELECT * FROM km_stage
       QUALIFY row_number() OVER(PARTITION BY ref ORDER BY rev DESC,gone DESC,(fingerprint='REJECTED') DESC)=1""")
    if (
        action == "sync"
        and src not in ("nvd", "attack")
        and db.execute("SELECT count(*) FROM km_stage").fetchone()
        != db.execute("SELECT count(*) FROM candidates").fetchone()
    ):
        raise ValueError("duplicate identifier")
    if action == "sync" and src in ("kev", "epss"):
        stamp = db.execute("SELECT max(rev) FROM candidates").fetchone()[0]
        if stamp < json.loads(previous).get("_asof", ""):
            raise ValueError("older feed")
        manifest["_asof"] = stamp
    if (
        action == "sync"
        and replace
        and src not in ("behavior", "experience")
        and total >= 10
        and db.execute("SELECT count(*) FROM candidates WHERE NOT gone").fetchone()[0]
        < total * 0.50
    ):
        raise ValueError("suspicious reduction")
    db.execute(
        """CREATE TEMP TABLE delta AS
       SELECT coalesce(s.ref,t.ref) AS ref,t.title,t.body,t.rev,t.fingerprint,t.terms
       FROM candidates s FULL JOIN (SELECT * FROM km_data WHERE scope=? AND src=?) t USING(ref)
       WHERE (s.ref IS NULL AND ?) OR
         (s.ref IS NOT NULL AND (? OR t.ref IS NULL OR s.rev>t.rev OR (s.rev=t.rev AND t.fingerprint!='REJECTED')) AND
         ((s.gone AND t.ref IS NOT NULL) OR (NOT s.gone AND s.fingerprint IS DISTINCT FROM t.fingerprint)))""",
        [scope, src, replace, src != "nvd" or action == "rollback"],
    )
    changed = db.execute("SELECT count(*) FROM delta").fetchone()[0]
    if changed:
        g += 1
        db.execute("INSERT INTO km_undo SELECT ?,?,?,* FROM delta", [scope, src, g])
        db.execute(
            """DELETE FROM km_data WHERE scope=? AND src=? AND ref IN (SELECT d.ref FROM delta d
            LEFT JOIN candidates c ON d.ref=c.ref WHERE c.gone OR c.ref IS NULL)""",
            [scope, src],
        )
        db.execute(
            """INSERT OR REPLACE INTO km_data
             SELECT ?,?,s.ref,s.title,s.body,s.rev,s.fingerprint,s.terms FROM candidates s JOIN delta USING(ref) WHERE NOT s.gone""",
            [scope, src],
        )
        db.execute(
            "INSERT INTO km_versions VALUES(?,?,?,?,?,?,?,?)",
            [scope, src, g, when, actor, action, changed, previous],
        )
        db.execute(
            "DELETE FROM km_undo WHERE scope=? AND src=? AND g<=?", [scope, src, g - 3]
        )
        db.execute(
            "DELETE FROM km_versions WHERE scope=? AND src=? AND g<=?",
            [scope, src, g - 20],
        )
        enqueue_changes(db, scope, src, g, when)
    if action != "rollback" and src == "nvd":
        db.execute(
            """UPDATE km_data AS t SET rev=s.rev FROM candidates s
           WHERE t.scope=? AND t.src=? AND t.ref=s.ref AND NOT s.gone AND t.fingerprint=s.fingerprint AND t.rev<s.rev""",
            [scope, src],
        )
    total = db.execute(
        "SELECT count(*) FROM km_data WHERE scope=? AND src=? AND fingerprint!='REJECTED'",
        [scope, src],
    ).fetchone()[0]
    db.execute(
        """UPDATE km_sources SET generation=?,manifest=?,success=?,due=?,amount=?,fault='',failures=0,paused=?
     WHERE scope=? AND src=?""",
        [
            g,
            json.dumps(manifest),
            when,
            when + period,
            total,
            action == "rollback",
            scope,
            src,
        ],
    )
    return changed


def lookup_extra(db, site, ctx, now=None):
    ids = links(ctx)
    query = (
        ctx["asset"]
        + " "
        + " ".join(
            x["title"] + " " + " ".join(x["attrs"].values()) for x in ctx["signals"]
        )
    )
    words = tokens(query)[:100]
    # Avoid scanning global CVE/SID catalogues for unrelated traffic.
    selected = sorted(
        set(ALL) - HIGH_VOLUME
        | {x.split(":", 1)[0] for x in ids if x.split(":", 1)[0] in HIGH_VOLUME}
    )
    rows = db.execute(
        """SELECT ref,title,body,coalesce(json_extract_string(manifest,'$._asof'),rev),src,period,success,fault,paused, (ref IN (SELECT unnest(?))) exact_hit FROM km_data
        JOIN km_sources USING(scope,src) WHERE fingerprint!='REJECTED' AND enabled AND scope IN ('*',?) AND src IN (SELECT unnest(?)) AND
        (ref IN (SELECT unnest(?)) OR (src NOT IN ('nvd','epss','kev') AND list_has_any(terms,?)))
        ORDER BY exact_hit DESC,CASE src WHEN 'kev' THEN 0 WHEN 'nvd' THEN 1 WHEN 'epss' THEN 2
             WHEN 'custom' THEN 3 WHEN 'attack' THEN 4 WHEN 'experience' THEN 5 ELSE 7 END,
        len(list_intersect(terms,?)) DESC,ref LIMIT 6""",
        [ids, site, selected, ids, words, words],
    ).fetchall()
    return [
        dict(
            ref=k,
            title=t[:90],
            text=excerpt(b, words),
            version=v,
            stale=bool(
                fault
                or paused
                or (period and now is not None and now > last + period + 300)
            ),
        )
        for k, t, b, v, source, period, last, fault, paused, exact in rows
    ]
