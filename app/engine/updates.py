# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Keeps the knowledge up to date: one list after the other, a failed one later again, the last good state stays. Nothing leaves the SC Manager while online is off."""

import json
import logging
import threading

from .events import check_id
from .sources import (
    ALL,
    DAY,
    PRIVATE_SOURCES,
    PUBLIC,
    PUBLIC_SOURCES,
    Download,
    doc,
    fetch,
)
from .vault import init_stage, publish, scope_for, stage


class Updates:
    def __init__(
        self,
        engine,
        *,
        sites,
        transport=None,
    ):
        self.e = engine
        self.sites = sites
        self.get = transport or (lambda url, etag: fetch(url, etag, engine.stop))
        self.active = None
        self.guard = threading.Lock()
        self.last_scan = None
        engine.sql(
            "INSERT INTO km_options VALUES('online','no') ON CONFLICT DO NOTHING"
        )
        self.discover()

    def online(self):
        return (
            self.e.sql("SELECT setting FROM km_options WHERE name='online'")[0][0]
            == "yes"
        )

    def discover(self):
        e = self.e
        scopes = [PUBLIC] + [
            check_id(x) for x in self.sites() if e.permitted(x) is True
        ]
        with e.transaction():
            for owner in set(scopes):
                exists = {
                    x[0]
                    for x in e.sql("SELECT src FROM km_sources WHERE scope=?", owner)
                }
                for key, spec in (
                    PUBLIC_SOURCES if owner == PUBLIC else PRIVATE_SOURCES
                ).items():
                    if key not in exists:
                        e.sql(
                            "INSERT INTO km_sources(scope,src,enabled,period) VALUES(?,?,?,?)",
                            owner,
                            key,
                            spec.on,
                            spec.seconds,
                        )
        self.known = set(scopes)
        self.last_scan = e.now()

    def allowed(self, owner):
        return owner == PUBLIC or self.e.permitted(owner)

    def set_online(self, online):
        if type(online) is not bool:
            raise ValueError("online")
        self.e.sql(
            "UPDATE km_options SET setting=? WHERE name='online'",
            "yes" if online else "no",
        )

    def require(self, site, key):
        if key in PUBLIC_SOURCES:
            return PUBLIC
        owner = scope_for(site, key)
        if not self.allowed(site):
            raise PermissionError()
        return owner

    def switch(self, site, key, on):
        """one list on or off"""
        owner = self.require(site, key)
        if type(on) is not bool or key == "custom":
            raise ValueError("enabled")
        self.e.sql(
            "UPDATE km_sources SET enabled=?,requested=requested+1,due=0,paused=false WHERE scope=? AND src=?",
            on,
            owner,
            key,
        )

    def changed(self, site, key):
        """a case was decided: look again soon"""
        self.e.sql(
            "UPDATE km_sources SET requested=requested+1,due=0 WHERE scope=? AND src=? AND enabled",
            check_id(site),
            key,
        )

    def request(self, site, key):
        owner = self.require(site, key)
        if key == "custom":
            raise ValueError("not scheduled")
        if not self.e.sql(
            "UPDATE km_sources SET requested=requested+1,due=0,paused=false WHERE scope=? AND src=? AND enabled RETURNING src",
            owner,
            key,
        ):
            raise ValueError("disabled")

    def internal(self, site, key):
        e = self.e
        if key == "experience":
            for cid, asset, score, verdict, stamp, raw in e.sql(
                """SELECT cid,asset,score,feedback,stamp,context FROM cases
             WHERE site=? AND stamp>=? AND feedback!='open'""",
                site,
                e.now() - 30 * DAY,
            ):
                said = "bestätigt" if verdict == "confirmed" else "Fehlalarm"
                yield doc(
                    cid,
                    asset + " · " + said,
                    f"{asset} | {json.loads(raw)['signals'][0]['title']} | Wert {score} | Entscheidung: {said}",
                    str(stamp),
                )
        elif key == "behavior":
            for asset, n, score, stamp, peers in e.sql(
                """WITH dataset AS (SELECT asset,score,stamp,context FROM cases WHERE site=? AND stamp>=?),
               targets AS (SELECT asset,unnest(json_extract_string(context,'$.signals[*].attrs.dest_ip')) peer FROM dataset),
               ranked AS (SELECT asset,peer,count(*) n FROM targets WHERE peer IS NOT NULL GROUP BY asset,peer
                  QUALIFY row_number() OVER (PARTITION BY asset ORDER BY count(*) DESC,peer)<=10)
               SELECT asset,n,score,stamp,peers FROM (SELECT asset,count(*) n,max(score) score,max(stamp) stamp FROM dataset GROUP BY asset)
               LEFT JOIN (SELECT asset,list(peer ORDER BY n DESC,peer) peers FROM ranked GROUP BY asset) USING(asset)""",
                site,
                e.now() - 7 * DAY,
            ):
                yield doc(
                    asset,
                    asset + " · letzte 7 Tage",
                    f"{n} Gruppen, höchster lokaler Score {score}, beobachtete Ziele "
                    + ", ".join(peers or []),
                    str(stamp),
                )

    def tick(self):
        e = self.e
        if self.last_scan is None or self.last_scan <= e.now() - 60:
            self.discover()
        for owner, key in e.sql(
            """SELECT scope,src FROM km_sources WHERE enabled AND NOT paused AND period>0
                AND due<=? AND (? OR scope!='*') ORDER BY due, CASE src WHEN 'kev' THEN 0 WHEN 'nvd' THEN 3 WHEN 'epss' THEN 2 ELSE 1 END,src LIMIT 10000""",
            e.now(),
            self.online(),
        ):
            if self.allowed(owner):
                self.refresh(owner, key)
                return True
        return False

    def refresh(self, owner, key):
        if (
            key == "custom"
            or (owner == PUBLIC) != (key in PUBLIC_SOURCES)
            or key not in ALL
        ):
            raise ValueError("source")
        if not self.allowed(owner) or (owner == PUBLIC and not self.online()):
            return False
        with self.guard:
            self.active = (owner, key)
            try:
                return self._run(owner, key)
            finally:
                self.active = None

    def _run(self, owner, key):
        e = self.e
        spec = e.sql(
            "SELECT manifest,period,generation,failures,requested FROM km_sources WHERE scope=? AND src=? AND enabled AND NOT paused",
            owner,
            key,
        )
        if not spec:
            return False
        raw, period, g, errors, request_id = spec[0]
        manifest = json.loads(raw)
        with e.lock:
            db = e.db.cursor()

        def checked(url, etag):
            if (
                e.stop.is_set()
                or not self.online()
                or not e.sql(
                    "SELECT 1 FROM km_sources WHERE scope=? AND src=? AND enabled",
                    owner,
                    key,
                )
            ):
                raise InterruptedError()
            return self.get(url, etag)

        try:
            init_stage(db)
            if owner == PUBLIC:
                download = Download(checked, manifest, e.now(), False)
                count = stage(db, key, download.rows(key), e.stop)
                manifest = download.manifest
                if download.changed and count < 1:
                    raise ValueError("empty public feed")
            else:
                stage(db, key, self.internal(owner, key), e.stop)
            if (
                e.stop.is_set()
                or not self.allowed(owner)
                or (owner == PUBLIC and not self.online())
            ):
                raise InterruptedError()
            with e.lock:
                if not e.sql(
                    "SELECT 1 FROM km_sources WHERE scope=? AND src=? AND enabled AND NOT paused AND generation=?",
                    owner,
                    key,
                    g,
                ):
                    return False
                if owner == PUBLIC and not self.online():
                    return False
                db.execute("BEGIN")
                if owner == PUBLIC and not download.changed:
                    db.execute(
                        "UPDATE km_sources SET manifest=?,success=?,due=?,fault='',failures=0 WHERE scope=? AND src=?",
                        [json.dumps(manifest), e.now(), e.now() + period, owner, key],
                    )
                else:
                    publish(
                        db,
                        owner,
                        key,
                        manifest,
                        e.now(),
                        "system",
                        replace=key != "nvd",
                        expected=g,
                    )
                # A committed host change during staging must survive this publication.
                db.execute(
                    "UPDATE km_sources SET due=0 WHERE scope=? AND src=? AND requested!=?",
                    [owner, key, request_id],
                )
                db.execute("COMMIT")
            return True
        except InterruptedError:
            return False
        except Exception as exc:
            try:
                db.execute("ROLLBACK")
            except Exception:
                pass
            text = type(exc).__name__
            if isinstance(exc, FileNotFoundError):
                text = "HTTP 404"
            elif str(exc) in (
                "older feed",
                "duplicate identifier",
                "NVD checksum",
                "NVD metadata",
                "EPSS date",
                "suspicious reduction",
                "empty public feed",
                "incomplete download",
            ):
                text = str(exc)
            logging.warning("Knowledge refresh %s failed (%s)", key, text)
            e.sql(
                "UPDATE km_sources SET failures=failures+1,fault=?,due=? WHERE scope=? AND src=? AND generation=? AND requested=?",
                text,
                e.now() + min(period, 300 * 2 ** min(6, errors)),
                owner,
                key,
                g,
                request_id,
            )
            return False
        finally:
            db.close()

    def custom(self, site, key, title, text, actor, remove=False):
        self.require(site, "custom")
        check_id(key)
        e = self.e
        with e.transaction():
            init_stage(e.db)
            if not remove:
                stage(
                    e.db,
                    "custom",
                    [doc(key, title, text, str(e.now()))],
                    e.stop,
                )
            else:
                e.sql(
                    "INSERT INTO km_stage VALUES(?,'','','','',[]::VARCHAR[],true)",
                    "custom:" + key,
                )
            return publish(
                e.db,
                site,
                "custom",
                {},
                e.now(),
                check_id(actor),
                action="remove" if remove else "edit",
                replace=False,
            )

    def rollback(self, site, key, actor, generation):
        owner = self.require(site, key)
        e = self.e
        if type(generation) is not int or generation < 1:
            raise ValueError("generation")
        with e.transaction():
            row = e.sql(
                "SELECT previous FROM km_versions WHERE scope=? AND src=? AND g=?",
                owner,
                key,
                generation,
            )
            if not row:
                raise ValueError("missing revision")
            init_stage(e.db)
            e.sql(
                """INSERT INTO km_stage SELECT ref,title,body,rev,fingerprint,terms,fingerprint IS NULL
                     FROM km_undo WHERE scope=? AND src=? AND g=?""",
                owner,
                key,
                generation,
            )
            return publish(
                e.db,
                owner,
                key,
                json.loads(row[0][0]),
                e.now(),
                check_id(actor),
                "rollback",
                False,
                generation,
            )

    def review(self):
        """something new about a case is known (a hole in it is exploited now): look at it once more. One at a time, never before new cases"""
        e = self.e
        owners = [
            s
            for (s,) in e.sql("SELECT DISTINCT site FROM km_review")
            if self.allowed(s)
        ]
        if not owners:
            return False
        with e.transaction():
            row = e.sql(
                """SELECT c.site,c.cid,k.reason,c.context FROM km_review k
             JOIN cases c USING(site,cid) WHERE c.site IN (SELECT unnest(?)) AND c.state IN ('done','failed')
             AND NOT EXISTS(SELECT 1 FROM cases b WHERE b.site=c.site AND b.state IN ('queued','running')
                AND json_extract_string(b.context,'$.review_reason') IS NOT NULL)
             ORDER BY c.score DESC,k.stamp LIMIT 1""",
                owners,
            )
            if not row:
                return False
            site, cid, why, raw = row[0]
            e.sql("DELETE FROM km_review WHERE site=? AND cid=?", site, cid)
            context = json.loads(raw)
            for key in ("references", "deep_references", "model"):
                context.pop(key, None)
            context["review_reason"] = why
            e.sql(
                "UPDATE cases SET state='queued',quick=NULL,deep=NULL,attempts=0,due=0,context=? WHERE site=? AND cid=?",
                json.dumps(context),
                site,
                cid,
            )
            return True

    def lists(self):
        """the public ones, for the page"""
        e, now = self.e, self.e.now()
        return [
            dict(
                key=key,
                name=ALL[key].label,
                on=on,
                last=success,
                error=err if fail else "",
                count=n,
                paused=paused,
                generation=g,
                back=g > 1,
                stale=bool(success and now > success + 2 * period + 300),
                busy=self.active == (PUBLIC, key),
            )
            for key, on, period, success, err, fail, n, paused, g in e.sql(
                "SELECT src,enabled,period,success,fault,failures,amount,paused,generation FROM km_sources WHERE scope=? ORDER BY list_position(?,src)",
                PUBLIC,
                list(PUBLIC_SOURCES),
            )
        ]

    def notes(self, site):
        return [
            dict(id=ref[7:], title=t, text=b)
            for ref, t, b in self.e.sql(
                "SELECT ref,title,body FROM km_data WHERE scope=? AND src='custom' ORDER BY title LIMIT 200",
                check_id(site),
            )
        ]

    def search(self, sites, words):
        """in the public lists and in what belongs to these firewalls"""
        return [
            dict(ref=ref, title=t, text=b, site="" if scope == PUBLIC else scope)
            for ref, t, b, scope in self.e.sql(
                """SELECT ref,title,body,scope FROM km_data WHERE fingerprint!='REJECTED' AND (scope='*' OR scope IN (SELECT unnest(?::VARCHAR[])))
                AND contains(lower(ref||' '||title||' '||body),lower(?)) ORDER BY ref LIMIT 30""",
                sites,
                str(words)[:120],
            )
        ]
