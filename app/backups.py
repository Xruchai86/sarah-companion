# Copyright (c) 2026 V.C. Alle Rechte vorbehalten.
"""Encrypted configurations of the firewalls. A firewall encrypts its own one and sends it here in pieces (central_backup.py in the plugin); this side never
learns the password and cannot open a file. It keeps the last KEEP of each firewall and gives them back to the same one, and to a user who may release
changes there: OPNsense's import opens the file with the password on any machine.

  <dir>/backups/<firewall>/<sha256>.enc   the file, its name is its hash
  <dir>/backups/index.json                {firewall: {name, area, rows: [{id, t, size, version, at}]}}; it stays when the firewall is removed here: the one
                                          time such a file is needed is when the firewall is gone"""
import glob
import hashlib
import json
import os
import re
import shutil
import threading

KEEP, PIECE, MAX, ROOM = 30, 700000, 24 * 1024 * 1024, 300 * 1024 * 1024
RE_SHA, RE_FW = re.compile(r'[0-9a-f]{64}'), re.compile(r'[0-9a-f]{12}')
RE_FILE = re.compile(rb'---- BEGIN config\.xml ----\n(?:[A-Za-z0-9]{1,20}: [^\n<>]{0,80}\n){1,8}\n[A-Za-z0-9+/=\n]+---- END config\.xml ----\n')


class Backups:
    def __init__(self, fleet):
        self.fleet, self.dir, self.lock = fleet, os.path.join(fleet.dir, 'backups'), threading.RLock()
        try:
            with open(os.path.join(self.dir, 'index.json'), encoding='utf-8') as f:
                self.d = json.load(f)
        except FileNotFoundError:
            self.d = {}
        except ValueError:                                       # unreadable: the files are what counts, so the list is made from them
            os.replace(os.path.join(self.dir, 'index.json'), os.path.join(self.dir, 'index.json.bad'))
            self.d = self._scan()
        self.on = {}                                             # firewall -> (sha256, next piece) of the file that is arriving
        fleet.backups = self

    def _scan(self):
        out = {}
        for p in glob.glob(os.path.join(self.dir, '*', '*.enc')):
            fid, sha = os.path.basename(os.path.dirname(p)), os.path.basename(p)[:-4]
            if RE_FW.fullmatch(fid) and RE_SHA.fullmatch(sha):
                f, s = self.fleet.d.get(fid) or {}, os.stat(p)
                out.setdefault(fid, {'name': f.get('name', 'Firewall ' + fid), 'area': f.get('area', 'own'), 'rows': []})['rows'].append({'id': sha, 't': int(s.st_mtime), 'size': s.st_size, 'version': '', 'at': int(s.st_mtime)})
        for x in out.values():
            x['rows'].sort(key=lambda r: -r['t'])
        return out

    def _save(self):
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        tmp = os.path.join(self.dir, 'index.json.tmp')
        with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), 'w', encoding='utf-8') as f:
            json.dump(self.d, f)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, os.path.join(self.dir, 'index.json'))

    def _path(self, fid, sha):
        return os.path.join(self.dir, fid, sha + '.enc')

    def _rows(self, fid):
        return (self.d.get(fid) or {}).get('rows') or []

    # ---------------------------------------------------------------- the firewall's side -> (HTTP status, answer)
    def call(self, fid, f, d):
        """fid, f: who it is, its key has been checked"""
        sha, n = d.get('sha'), d.get('n')
        if not RE_FW.fullmatch(fid) or not isinstance(sha, str) or not RE_SHA.fullmatch(sha) or type(n) is not int or not 0 <= n <= MAX // 1000:
            return 400, {'error': 'invalid'}
        with self.lock:
            return self._get(fid, sha, n) if d.get('op') == 'get' else self._put(fid, f, sha, n, d) if d.get('op') == 'put' else (400, {'error': 'invalid'})

    def _get(self, fid, sha, n):
        r = next((r for r in self._rows(fid) if r['id'] == sha), None)
        of = (r['size'] + PIECE - 1) // PIECE if r else 0
        if n >= of:
            return 404, {'error': 'unknown'}
        try:
            with open(self._path(fid, sha), 'rb') as f:
                f.seek(n * PIECE)
                return 200, {'data': f.read(PIECE).decode('ascii'), 'of': of}
        except OSError:
            return 404, {'error': 'unknown'}

    def _put(self, fid, f, sha, n, d):
        data, size, of, t, ver = d.get('data'), d.get('size'), d.get('of'), d.get('t'), d.get('version')
        if not isinstance(data, str) or not data.isascii() or not 0 < len(data) <= PIECE or any(type(x) is not int for x in (size, of, t)) or not (0 < size <= MAX and n < of and 0 < t < 2 ** 40):
            return 400, {'error': 'invalid'}
        part = os.path.join(self.dir, fid, 'part')
        if n == 0:
            os.makedirs(os.path.dirname(part), mode=0o700, exist_ok=True)
            if shutil.disk_usage(self.dir).free < ROOM + size:
                return 507, {'error': 'full'}
            self.on[fid] = (sha, 0)
        if self.on.get(fid) != (sha, n):
            return 409, {'error': 'order'}
        with open(os.open(part, os.O_WRONLY | os.O_CREAT | (os.O_TRUNC if n == 0 else os.O_APPEND), 0o600), 'ab') as out:
            out.write(data.encode())
            got = out.tell()
        self.on[fid] = (sha, n + 1)
        if got > size or (n + 1 == of) != (got == size):
            return self._bad(fid, part)
        if got < size:
            return 200, {'ok': True}
        with open(part, 'rb') as x:
            raw = x.read()
        if hashlib.sha256(raw).hexdigest() != sha or not RE_FILE.fullmatch(raw):     # never anything that is not encrypted
            return self._bad(fid, part)
        os.replace(part, self._path(fid, sha))
        del self.on[fid]
        rows = [{'id': sha, 't': t, 'size': size, 'version': re.sub(r'[^\w. +-]', '', str(ver or ''))[:40], 'at': int(self.fleet.clock())}] + [r for r in self._rows(fid) if r['id'] != sha]
        self.d[fid] = {'name': f['name'], 'area': f['area'], 'rows': rows[:KEEP]}
        self._save()
        for r in rows[KEEP:]:
            self._unlink(fid, r['id'])
        return 200, {'ok': True, 'have': [r['id'] for r in rows[:KEEP]]}

    def _bad(self, fid, part):
        self.on.pop(fid, None)
        os.unlink(part)
        return 400, {'error': 'invalid'}

    def _unlink(self, fid, sha):
        try:
            os.unlink(self._path(fid, sha))
        except FileNotFoundError:
            pass

    # ---------------------------------------------------------------- the user's side
    def who(self, fid):
        """{name, area} now, or as it was when the firewall was removed; None: nothing here"""
        x = self.d.get(fid)
        f = self.fleet.d.get(fid)
        return dict({'name': (f or x)['name'], 'area': (f or x)['area'], 'gone': not f}) if x else None

    def public(self):
        with self.lock:
            return [dict(self.who(i), fw=i, rows=list(x['rows'])) for i, x in self.d.items() if x['rows']]

    def file(self, fid, sha):
        """-> (path, name for the download) or None"""
        with self.lock:
            r = next((r for r in self._rows(fid) if r['id'] == sha), None)
            p = r and self._path(fid, sha)
            return (p, r) if r and os.path.isfile(p) else None

    def drop(self, fid, sha):
        """sha '': everything of this firewall"""
        with self.lock:
            rows = self._rows(fid)
            go = [r for r in rows if not sha or r['id'] == sha]
            if not go:
                return 0
            left = [r for r in rows if r not in go]
            if left:
                self.d[fid]['rows'] = left
            else:
                del self.d[fid]
            self._save()
            for r in go:
                self._unlink(fid, r['id'])
            return len(go)
