#!/usr/bin/env python3
"""Read-only byte inventory check for a trusted notice manifest, not legal approval.
Source/module/version/source_path are descriptive metadata, never read targets.
"""
import argparse
import hashlib
import json
import os
from pathlib import PurePosixPath
import re
import stat

MAX_FILES = 128
MAX_FILE = 1024 * 1024
MAX_TOTAL = 8 * 1024 * 1024
class Rejected(Exception): pass

def require(ok, code):
    if not ok: raise Rejected(code)

def pairs(items):
    out = {}
    for k, v in items:
        require(k not in out, 'manifest_schema'); out[k] = v
    return out

def text(v):
    return isinstance(v, str) and 0 < len(v.encode('utf8')) <= 1024 and not any(ord(c) < 32 or 127 <= ord(c) <= 159 for c in v)

def safe_path(v):
    require(isinstance(v, str) and 0 < len(v) <= 240, 'path')
    p = PurePosixPath(v)
    require(v != '.' and str(p) == v and not p.is_absolute() and all(x not in ('.', '..') for x in p.parts) and re.fullmatch(r'[A-Za-z0-9_./@+-]+', v), 'path')
    require(v != 'manifest.json' and 'manifest.json' not in p.parts, 'path')
    return v

def parse(raw):
    try: m = json.loads(raw, object_pairs_hook=pairs)
    except (ValueError, UnicodeError): raise Rejected('manifest_schema')
    require(isinstance(m, dict) and set(m) == {'schema', 'entries'} and type(m['schema']) is int and m['schema'] == 1, 'manifest_schema')
    require(isinstance(m['entries'], list) and 1 <= len(m['entries']) <= MAX_FILES, 'manifest_schema')
    result = {}; total = 0
    for e in m['entries']:
        require(isinstance(e, dict) and set(e) == {'path','source','module','version','source_path','sha256','size','status'}, 'manifest_schema')
        n = safe_path(e['path']); require(n not in result, 'manifest_duplicate')
        require(e['status'] == 'preserved_license' and all(text(e[k]) for k in ('source','module','version','source_path')), 'manifest_schema')
        require(type(e['size']) is int and 0 < e['size'] <= MAX_FILE and isinstance(e['sha256'], str) and re.fullmatch('[0-9a-f]{64}', e['sha256']), 'manifest_schema')
        total += e['size']; require(total <= MAX_TOTAL, 'resource_limit'); result[n] = e
    return result

def regular(fd):
    s = os.fstat(fd)
    require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and 0 <= s.st_size <= MAX_FILE, 'file_type_size')
    data = b''
    while True:
        b = os.read(fd, min(65536, MAX_FILE + 1 - len(data)))
        if not b: break
        data += b; require(len(data) <= MAX_FILE, 'file_size')
    after = os.fstat(fd)
    require((s.st_dev,s.st_ino,s.st_size,s.st_mtime_ns,s.st_ctime_ns)==(after.st_dev,after.st_ino,after.st_size,after.st_mtime_ns,after.st_ctime_ns) and len(data)==s.st_size, 'file_changed')
    return data

def verify(root):
    # Root is explicitly selected by the caller; never follow a final root symlink.
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        mf = os.open('manifest.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        try: entries = parse(regular(mf))
        finally: os.close(mf)
        dirs = set()
        for n in entries:
            dirs.update(str(p) for p in PurePosixPath(n).parents if str(p) != '.')
        require(not dirs.intersection(entries), 'path_conflict')
        found = set(); found_dirs = set()
        def walk(directory, prefix=''):
            for name in os.listdir(directory):
                n = prefix + name
                if n == 'manifest.json': continue
                require(n in entries or n in dirs, 'unexpected_member')
                flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
                if n in dirs:
                    child = os.open(name, flags | os.O_DIRECTORY, dir_fd=directory)
                    try: found_dirs.add(n); walk(child, n + '/')
                    finally: os.close(child)
                else:
                    child = os.open(name, flags, dir_fd=directory)
                    try: data = regular(child)
                    finally: os.close(child)
                    e = entries[n]; require(len(data)==e['size'] and hashlib.sha256(data).hexdigest()==e['sha256'], 'content_mismatch'); found.add(n)
        walk(fd)
        require(found == set(entries) and found_dirs == dirs, 'missing_member')
        return {'verified_files':len(found),'verified_bytes':sum(e['size'] for e in entries.values()),'legal_approval':False}
    finally: os.close(fd)

class QuietParser(argparse.ArgumentParser):
    def error(self, message): raise Rejected('arguments')

def main():
    p = QuietParser(description=__doc__); p.add_argument('--root', required=True)
    try:
        a = p.parse_args(); print(json.dumps(verify(a.root))); return 0
    except (Rejected, OSError, UnicodeError, ValueError, RecursionError) as e:
        print('rejected: ' + (str(e) if isinstance(e, Rejected) else 'input_unreadable')); return 1
if __name__ == '__main__': raise SystemExit(main())
