# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Cases. Events of one device inside a window of ten minutes become one case; the same finding again within a day is counted on that case, not made a new one.
The value of a case comes from fixed rules (feed.py), never from the model: the model explains it and can only ask for a second, closer look.
One writer, one file of its own. Nothing here can change a firewall."""

import json
import logging
import os
import threading
import time
from contextlib import contextmanager

from . import vault
from ..sarahs import Busy
from .context import budget, build, reference
from .events import check_id, digest, normalize, reaction
from .model import CTX, ask

log = logging.getLogger("sarah.engine")
DAY = 86400
WINDOW = 600
KEEP = 30  # days
MAX_EVENTS, MAX_OPEN = 200000, 2000  # of one firewall
AGAIN = (600, 3600, 6 * 3600)  # the model was away or its answer useless: next try after
DDL = (
    vault.DDL
    + """
CREATE TABLE IF NOT EXISTS sarah_meta(generation VARCHAR);
CREATE TABLE IF NOT EXISTS offsets(site VARCHAR,stream VARCHAR,marker VARCHAR,PRIMARY KEY(site,stream));
CREATE TABLE IF NOT EXISTS incoming(site VARCHAR,src VARCHAR,uid VARCHAR,asset VARCHAR,
 stamp DOUBLE, bucket BIGINT,score INTEGER,payload VARCHAR,cid VARCHAR,signature VARCHAR,PRIMARY KEY(site,src,uid));
CREATE TABLE IF NOT EXISTS cases(site VARCHAR,cid VARCHAR,asset VARCHAR,stamp DOUBLE,score INTEGER,
 context VARCHAR,state VARCHAR,quick VARCHAR,deep VARCHAR,attempts INTEGER DEFAULT 0,
 due DOUBLE DEFAULT 0,feedback VARCHAR DEFAULT 'open',notice VARCHAR DEFAULT 'none',notice_due DOUBLE DEFAULT 0,
 again BIGINT DEFAULT 0,seen DOUBLE,PRIMARY KEY(site,cid));
"""
)
TABLES = ("incoming", "cases", "offsets", *vault.CASE_TABLES)


class Full(RuntimeError):
    """too much is waiting: the same events come again with the next look"""


def dump(d):
    return json.dumps(d, ensure_ascii=False, separators=(",", ":"))


def open_db(path):
    import duckdb

    db = duckdb.connect(
        path,
        config={
            "enable_external_access": "false",
            "threads": "2",
            "memory_limit": "768MB",
        },
    )
    try:
        os.chmod(path, 0o600)
        tables = {x[0] for x in db.execute("SHOW TABLES").fetchall()}
        if tables and (
            "sarah_meta" not in tables
            or db.execute("SELECT generation FROM sarah_meta").fetchall()
            != [("sc-1",)]
        ):
            raise ValueError("not our file")
        db.execute("BEGIN")
        db.execute(DDL)
        if not tables:
            db.execute("INSERT INTO sarah_meta VALUES ('sc-1')")
        db.execute("UPDATE cases SET state='queued' WHERE state='running'")
        db.execute("COMMIT")
        return db
    except BaseException:
        db.close()
        raise


class Engine:
    """sites() -> the firewalls it may look at now; chat: model.ask; notify(site, case) -> True sent, False not wanted, None later"""

    def __init__(self, path, sites, chat, notify, clock=time.time, two=lambda: False):
        self.sites, self.chat, self.notify, self.now = sites, chat, notify, clock
        self.two = two  # is there a small model for the first look?
        self.lock, self.stop, self.knowledge = threading.RLock(), threading.Event(), None
        self.db = open_db(path)

    def permitted(self, site):
        return site in self.sites()

    def sql(self, s, *args):
        with self.lock:
            return self.db.execute(s, list(args)).fetchall()

    @contextmanager
    def transaction(self):
        with self.lock:
            self.sql("BEGIN")
            try:
                yield
                self.sql("COMMIT")
            except BaseException:
                self.sql("ROLLBACK")
                raise

    # ------------------------------------------------------------ events
    def marker(self, site, stream):
        r = self.sql(
            "SELECT marker FROM offsets WHERE site=? AND stream=?", site, stream
        )
        return r[0][0] if r else None

    def ingest(self, site, records, stream=None, marker=None):
        """events of one firewall, and how far its logs are read: both or nothing. One that is there already is skipped"""
        check_id(site)
        if not isinstance(records, (tuple, list)) or len(records) > 1000:
            raise ValueError("page size")
        rows = [normalize(x) for x in records]
        with self.transaction():
            if not self.permitted(site):
                raise PermissionError("site")
            n = self._insert(site, rows) if rows else 0
            if stream:
                self.sql("INSERT OR REPLACE INTO offsets VALUES(?,?,?)", site, stream, marker)
            return n

    def _insert(self, site, rows):
        now = self.now()
        batch = [dump(x) for x in {(x["source"], x["uid"]): x for x in rows}.values()]
        total = self.sql("SELECT count(*) FROM incoming WHERE site=?", site)[0][0]
        self.sql(
            """INSERT INTO incoming
            SELECT ?,j->>'source',j->>'uid',j->>'asset',?,?,CAST(j->>'score' AS INTEGER),raw,NULL,j->>'fingerprint'
            FROM (SELECT j::VARCHAR raw,j FROM (SELECT unnest(from_json(?,'["JSON"]')) j))
            ON CONFLICT DO NOTHING""",
            site,
            now,
            int(now // WINDOW),
            "[" + ",".join(batch) + "]",  # one text, see vault.stage
        )
        after = self.sql("SELECT count(*) FROM incoming WHERE site=?", site)[0][0]
        waiting = self.sql(
            """SELECT (SELECT count(*) FROM cases WHERE site=? AND state IN ('queued','running')) +
            (SELECT count(*) FROM (SELECT DISTINCT asset,bucket FROM incoming WHERE site=? AND cid IS NULL))""",
            site,
            site,
        )[0][0]
        if after > MAX_EVENTS or after > total and waiting > MAX_OPEN:
            raise Full("events or cases of one firewall")
        return after - total

    # ------------------------------------------------------------ cases
    def aggregate(self):
        """the oldest group of events becomes a case, or is counted on the one that says the same"""
        now = self.now()
        with self.transaction():
            batch = self.sql(
                """SELECT site,asset,bucket,max(score),count(*),min(stamp),list(DISTINCT signature)
              FROM incoming WHERE cid IS NULL GROUP BY site,asset,bucket
              QUALIFY row_number() OVER(PARTITION BY site,asset ORDER BY bucket)=1
              ORDER BY max(score) DESC,min(stamp),site,asset LIMIT 1"""
            )
            if not batch:
                return False
            site, asset, bucket, score, n, first, signs = batch[0]
            args = site, asset, bucket
            group = "site=? AND asset=? AND bucket=? AND cid IS NULL"
            size, mean, sd = self.sql(
                """SELECT count(*),avg(n),stddev_pop(n) FROM (
                SELECT bucket,count(*) n FROM incoming WHERE site=? AND asset=? AND bucket<?
                AND stamp>=? GROUP BY bucket ORDER BY bucket DESC LIMIT 60)""",
                *args,
                first - 7 * DAY,
            )[0]
            anomaly = size >= 5 and n > max(3 * mean, mean + 3 * sd, 5)
            if anomaly:
                score = max(score, 41)
            # which findings this device had in its cases, and what was decided
            known = self.sql(
                """SELECT c.cid,c.score,c.feedback,c.stamp,list(DISTINCT i.signature) FROM cases c JOIN incoming i
                 ON c.site=i.site AND c.cid=i.cid WHERE c.site=? AND c.asset=? AND c.stamp>=?
                 GROUP BY c.cid,c.score,c.feedback,c.stamp ORDER BY c.stamp DESC,c.cid""",
                site,
                asset,
                now - KEEP * DAY,
            )
            same = next(
                (
                    cid
                    for cid, had, _f, t, s in known
                    if t >= now - DAY and had >= score and set(signs) <= set(s)
                ),
                None,
            )
            if same:
                self.sql(
                    "UPDATE cases SET again=again+?,seen=? WHERE site=? AND cid=?",
                    n,
                    now,
                    site,
                    same,
                )
                self.sql(
                    f"UPDATE incoming SET cid=?,payload=NULL WHERE {group}", same, *args
                )
                return True
            wrong = [
                (cid, set(s)) for cid, _h, f, _t, s in known if f == "false_positive"
            ]
            # one of each source first, then the highest values
            evidence = [
                json.loads(p)
                for (p,) in self.sql(
                    f"""SELECT payload FROM (SELECT payload,score,src,uid,
                row_number() OVER(PARTITION BY src ORDER BY score DESC,uid) AS rn
                FROM incoming WHERE {group}) ORDER BY rn,score DESC,src,uid LIMIT 12""",
                    *args,
                )
            ]
            history = self.sql(
                """SELECT cid,score,feedback,context FROM cases WHERE site=? AND asset=?
              AND stamp<? AND stamp>=? ORDER BY stamp DESC LIMIT 5""",
                site,
                asset,
                first,
                first - DAY,
            )
            cid = digest([site, asset, bucket, first, evidence[0]["uid"]])[:32]
            ctx = dict(
                asset=asset,
                count=n,
                sources=dict(
                    self.sql(
                        f"SELECT src,count(*) FROM incoming WHERE {group} GROUP BY src",
                        *args,
                    )
                ),
                signals=evidence,
                baseline=dict(active_windows=size, mean=mean, stddev=sd, spike=anomaly),
                history=[
                    dict(case=k, score=s, feedback=f, signals=json.loads(c)["sources"])
                    for k, s, f, c in history
                ],
                previous_false_positives=[
                    k for k, s in wrong if s & set(signs)
                ][:3],
                score=score,
                reaction=reaction(score),
            )
            # all of it was called a false alarm before: a case, but no message (a very high value still gets one)
            quiet = score < 81 and set(signs) <= set().union(*(s for _k, s in wrong))
            self.sql(
                """INSERT INTO cases(site,cid,asset,stamp,score,context,state,notice,seen)
                VALUES(?,?,?,?,?,?,'queued',?,?)""",
                site,
                cid,
                asset,
                first,
                score,
                dump(ctx),
                "pending" if score >= 61 and not quiet else "none",
                now,
            )
            self.sql(
                "INSERT INTO km_link SELECT ?,?,unnest(?)", site, cid, vault.links(ctx)
            )
            self.sql(
                f"UPDATE incoming SET cid=?,payload=NULL WHERE {group}", cid, *args
            )
            return True

    def deliver(self):
        """one message, once the case is judged, or after half an hour without a model"""
        now, may = self.now(), self.sites()
        self.sql(
            "UPDATE cases SET notice='expired' WHERE notice='pending' AND stamp<?",
            now - DAY,
        )
        job = self.sql(
            """SELECT site,cid FROM cases WHERE notice='pending' AND notice_due<=? AND site IN (SELECT unnest(?::VARCHAR[]))
            AND (state NOT IN ('queued','running') OR stamp<?) ORDER BY score DESC,stamp,cid LIMIT 1""",
            now,
            may,
            now - WINDOW - 1800,
        )
        if not job:
            return False
        site, cid = job[0]
        # noted first: a message that cannot be sent must not come again and again
        self.sql(
            "UPDATE cases SET notice_due=? WHERE site=? AND cid=?", now + 900, site, cid
        )
        r = self.notify(site, self.get_case(site, cid))
        if r is not None:
            self.sql(
                "UPDATE cases SET notice=? WHERE site=? AND cid=?",
                "sent" if r else "none",
                site,
                cid,
            )
        return True

    def told(self, site, asset):
        """did this device have its message today?"""
        return bool(
            self.sql(
                "SELECT 1 FROM cases WHERE site=? AND asset=? AND notice='sent' AND stamp>=? LIMIT 1",
                site,
                asset,
                self.now() - DAY,
            )
        )

    def analyze(self):
        """the most important open case: a short look, then a closer one when it is worth it"""
        with self.lock:
            self.sql("UPDATE cases SET state='queued' WHERE state='running'")
            job = self.sql(
                """SELECT site,cid,context,quick,attempts FROM cases WHERE state='queued' AND due<=? AND site IN (SELECT unnest(?::VARCHAR[]))
              ORDER BY (json_extract_string(context,'$.review_reason') IS NOT NULL),score DESC,stamp,cid LIMIT 1""",
                self.now(),
                self.sites(),
            )
            if not job:
                return False
            site, cid, raw, fast, attempts = job[0]
            self.sql(
                "UPDATE cases SET state='running' WHERE site=? AND cid=?", site, cid
            )
        try:
            ctx, deep = json.loads(raw), None
            if fast:
                quick = json.loads(fast)
            else:
                msg = self._context(site, ctx)
                try:
                    quick, name = ask(self._ask(site), msg)
                except ValueError:
                    if not self.two():
                        raise
                    quick, name = ask(self._ask(site, True), msg)  # the small one cannot do it
                ctx["model"] = ctx["quick_model"] = name
                ctx["references"] = [reference(d) for d in msg["knowledge"]]
                self.sql(
                    "UPDATE cases SET quick=?,context=? WHERE site=? AND cid=?",
                    dump(quick),
                    dump(ctx),
                    site,
                    cid,
                )
            if ctx["score"] >= 41 or quick["risk"] >= 41 or quick["escalate"]:
                msg = self._context(
                    site, ctx, triage={k: quick[k] for k in ("risk", "escalate")}
                )
                deep, ctx["model"] = ask(self._ask(site, True), msg, True)
                ctx["deep_references"] = [reference(d) for d in msg["knowledge"]]
            with self.transaction():
                self.sql(
                    "UPDATE cases SET state='done',deep=?,context=? WHERE site=? AND cid=?",
                    dump(deep) if deep else None,
                    dump(ctx),
                    site,
                    cid,
                )
                self.sql("DELETE FROM km_link WHERE site=? AND cid=?", site, cid)
                self.sql(
                    "INSERT INTO km_link SELECT c.site,c.cid,unnest(?) FROM cases c WHERE c.site=? AND c.cid=?",
                    vault.links(ctx),
                    site,
                    cid,
                )
        except (Busy, PermissionError):
            self.sql(
                "UPDATE cases SET state='queued',due=? WHERE site=? AND cid=?",
                self.now() + 20,
                site,
                cid,
            )
            return False
        except Exception as e:
            log.warning("a case was not judged (%s)", type(e).__name__)
            self.sql(
                "UPDATE cases SET state=?,attempts=attempts+1,due=? WHERE site=? AND cid=?",
                "failed" if attempts >= len(AGAIN) else "queued",
                self.now() + AGAIN[min(attempts, len(AGAIN) - 1)],
                site,
                cid,
            )
        return True

    def _ask(self, site, deep=False):
        def go(system, user, schema, tokens):
            if self.stop.is_set() or not self.permitted(site):
                raise PermissionError()
            return self.chat(site, system, user, schema, tokens, deep)

        return go

    def _context(self, site, ctx, **more):
        with self.lock:
            msg = build(self.db, site, ctx, self.now())
        msg.update(more)
        return budget(msg, CTX)

    # ------------------------------------------------------------ for the page
    def get_case(self, site, cid):
        found = self.cases([site], 1, cid=check_id(cid))
        return found[0] if found else None

    def cases(self, sites, limit=100, *, cid=None):
        rows = self.sql(
            """SELECT site,cid,asset,stamp,score,context,state,quick,deep,feedback,again,seen
            FROM cases WHERE site IN (SELECT unnest(?::VARCHAR[])) AND (? IS NULL OR cid=?) ORDER BY stamp DESC,cid LIMIT ?""",
            sites,
            cid,
            cid,
            limit,
        )
        return [
            dict(
                site=site,
                id=k,
                asset=a,
                stamp=t,
                score=p,
                context=json.loads(c),
                state=s,
                quick=json.loads(q) if q else None,
                deep=json.loads(d) if d else None,
                feedback=f,
                again=n,
                seen=e,
            )
            for site, k, a, t, p, c, s, q, d, f, n, e in rows
        ]

    def feedback(self, site, cid, decision):
        if decision not in ("open", "confirmed", "false_positive"):
            raise ValueError("decision")
        if not self.sql(
            "UPDATE cases SET feedback=?,notice=CASE WHEN notice='pending' THEN 'none' ELSE notice END WHERE site=? AND cid=? RETURNING cid",
            decision,
            check_id(site),
            check_id(cid),
        ):
            raise KeyError(cid)
        if self.knowledge:
            self.knowledge.changed(site, "experience")

    def retry(self, site, cid):
        return bool(
            self.sql(
                "UPDATE cases SET state='queued',due=0,attempts=0 WHERE site=? AND cid=? AND state='failed' RETURNING cid",
                check_id(site),
                check_id(cid),
            )
        )

    def prune(self):
        """cases older than KEEP days go, and events that never became one"""
        cut = self.now() - KEEP * DAY
        with self.transaction():
            for table in ("incoming", *vault.CASE_TABLES):
                self.sql(
                    f"DELETE FROM {table} WHERE (site,cid) IN (SELECT (site,cid) FROM cases WHERE stamp<?)",
                    cut,
                )
            self.sql("DELETE FROM cases WHERE stamp<?", cut)
            self.sql("DELETE FROM incoming WHERE stamp<?", cut)

    def erase(self, site):
        """everything about a firewall that is not connected any more"""
        with self.transaction():
            for table in TABLES:
                self.sql(f"DELETE FROM {table} WHERE site=?", check_id(site))
            for table in vault.PRIVATE_TABLES:
                self.sql(f"DELETE FROM {table} WHERE scope=?", site)
