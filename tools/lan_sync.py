#!/usr/bin/env python3
"""Copies this workspace and its data to another computer in the same LAN, once. Standard library only, Python 3.9, one file.

On the computer that has the data:

    python tools/lan_sync.py plan [--with PART] [--without PART]     what would be copied and how large it is
    python tools/lan_sync.py serve [--with PART] [--without PART]    lists the files, then serves them until Ctrl+C. Prints the address and a key

On the computer that gets it, in an empty folder such as D:\\lan-sync (the log and the list of received files stay there):

    curl.exe --noproxy * -O http://ADDRESS:8765/lan_sync.py
    python lan_sync.py pull --server ADDRESS --key KEY --drive D:
    python lan_sync.py verify                            reads everything from the disk again and compares it with the SHA-256 of the sender
    python lan_sync.py finish [--map OLD=NEW]            paths, git work trees, owner of the Ghidra projects, REFERENCE_PROJECTS.md

What is copied is in PARTS below. Where it lies comes from REFERENCE_PROJECTS.md above this file (or the .sample beside it), by the name in its first
column. On the other computer the paths are the same on --drive, or those of --reference FILE, a REFERENCE_PROJECTS.md written for that computer.

pull can be interrupted and started again: files that were received are not sent twice. Every file is checked while it is received, and only gets its
name when it is complete. A file that is there already and is not from pull is never overwritten: pull stops and lists such files; with --replace it
moves them to STATE/replaced first. Nothing is deleted. Links are not followed and not copied; they are listed.
The key keeps other computers of the LAN out. The transfer itself is not encrypted.
"""
from __future__ import annotations

import argparse
import collections
import concurrent.futures as cf
import datetime as dt
import fnmatch
import glob
import gzip
import hashlib
import hmac
import http.client
import http.server
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import NamedTuple

FORMAT = 1
PORT = 8765
HERE = Path(__file__).resolve().parent
REFERENCE = 'REFERENCE_PROJECTS.md'
FRAME = struct.Struct('>IBQ')           # row of the list, state, size; then the bytes and their SHA-256
SENT, MISSING, CHANGED = 0, 1, 2
CHUNK = 1 << 20
LARGE = 64 << 20                        # a file of this size is a request of its own
PART_NAME = '.lan-part'                 # at the end of the name of a file that is not complete
SPARE = 5 << 30                         # stays free on the disk that receives


class Part(NamedTuple):
    name: str
    role: str                           # first column of REFERENCE_PROJECTS.md
    sub: str
    how: str                            # all: every file. git: .git, and the files that git does not ignore. text: small text files only
    why: str
    only: tuple = ()                    # all: only these. git, text: these, too
    skip: tuple = ()
    asked: bool = False                 # only with --with


OLD_KEEP = tuple('r685613-' + n for n in ('android-1-prewarm-uf7', 'android-2-buildab-uf12', 'android-3-export-uf14',
                                          'win64-1-prewarm-uf0', 'win64-2-buildab-uf1', 'win64-3-export-uf1'))
ANDROID = tuple(f'r685613-android-{step}{by}' for by in ('', '-uf15') for step in ('1-prewarm', '2-buildab', '3-export'))      # by Unity, and by uforge
KEEP = ('r685613-base', *ANDROID)
RUNS = ('align', 'align-b', 'main-041', 'main-050', 'replay-041', 'replay-050', 'unity-probe', 'usage')
SCRATCH = ('android', 'replay', 'replay-*', 'runs', 'Library', 'ClientPublish', 'PackageCache', '__pycache__', 'crash')
PARTS = (
    Part('ghidra', 'ghidra', '', 'git', 'this repository, the Ghidra that was built from it, and what a build downloads',
         only=('.claude/settings.local.json', 'build/run', 'dependencies')),
    Part('ai-context', 'ghidra', 'ai-context', 'git', 'a repository of its own, with the first Ghidra project', only=('decompiled',), skip=('slice4*', 'l030c2_*')),
    Part('radare2', 'ghidra', 'external-repo/radare2', 'git', 'a clone, nothing of our own'),
    Part('binary-codegraph', 'binary-codegraph', '', 'git', 'with the ignored files that checks read',
         only=('var/samples', 'fixtures/*/build', 'docs/reviews/evidence', 'exporter/ghidra-extension/gradle.properties',
               'exporter/ghidra-extension/dist', 'exporter/ghidra-extension/lib')),
    Part('uforge', 'uforge', '', 'git', 'with the ignored files of dr2-mini that the checks compare with',
         only=('.secrets', 'test-projects/dr2-mini/Library', 'test-projects/dr2-mini/BuildCache', 'test-projects/dr2-mini/UserSettings', 'test-projects/dr2-mini/Logs',
               'var/dr2-assemblies', 'var/tools')),
    Part('uforge-align-a', 'uforge-align-a', '', 'git', 'work tree'),
    Part('uforge-align-b', 'uforge-align-b', '', 'git', 'work tree'),
    Part('uforge-align-c', 'uforge-align-c', '', 'git', 'work tree'),
    Part('bcgraph', 'bcgraph', '', 'all', 'the databases, complete'),
    Part('keep', 'keep-local', '', 'all', 'the project as it came from svn, and what Unity and uforge made of it for Android in each step, to compare with', only=KEEP),
    Part('uforge-prewarm', 'uforge-prewarm', '', 'all', 'reuse, runs, db, index. Left out: the data of the cache server that runs on this computer', skip=('accelerator-data', 'keep')),
    Part('ufw', 'ufw', '', 'all', 'scripts, records and the shader cache. android, win64 and out are made again from the snapshots',
         only=('dec', 'shader-cache', 'runs/*.txt', *('runs/' + r for r in RUNS)), skip=('*.dmp',)),
    Part('ufw-a', 'ufw-a', '', 'text', 'scripts, notes and decompiled code', only=('w27',), skip=(*SCRATCH, '*.dmp')),
    Part('ufw-b', 'ufw-b', '', 'text', 'scripts, notes and decompiled code', only=('TypeDb-All.json',), skip=(*SCRATCH, '*.dmp')),
    Part('ufw-c', 'ufw-c', '', 'text', 'scripts, notes and decompiled code', skip=(*SCRATCH, '*.dmp')),
    Part('keep-more', 'keep-local', '', 'all', "the same steps for the platform Windows, and an older run of uforge for Android", only=('r685613-*',), skip=(*KEEP, *OLD_KEEP), asked=True),
    Part('keep-old', 'keep-local', '', 'all', 'the six superseded snapshots', only=OLD_KEEP, asked=True),
    Part('player-034', 'ufw-a', 'runs/player-034', 'all', 'inputs and results of work order 034, only named in documents', skip=('*.dmp',), asked=True),
    Part('bcg-probe', 'binary-codegraph', 'var/probe-projects', 'all', 'small Unity projects and their builds: the reference of win_sbp_verify.py and win_player_verify.py of uforge', asked=True),
    Part('bcg-var', 'binary-codegraph', 'var', 'all', 'results of research on 2021.3.45f2, for the gates that are run by hand', skip=('probe-projects', 'samples'), asked=True),
    Part('ai-context-old', 'ghidra', 'ai-context', 'all', 'copies of the first Ghidra project', only=('slice4*', 'l030c2_*'), asked=True),
    Part('ufw-history', 'ufw', 'runs', 'all', 'results of finished work orders', skip=(*RUNS, '*.txt', '*.dmp'), asked=True),
)
TEXT = {'', '.py', '.sh', '.md', '.txt', '.tsv', '.json', '.c', '.asm', '.cs', '.patch', '.diff', '.log', '.out', '.csv', '.cpp', '.h', '.hpp', '.il', '.cmd', '.bat',
        '.ps1', '.sql', '.yaml', '.yml', '.xml', '.pkl'}
TEXT_SIZE = 2 << 20
# finish changes the paths in these files
SCRIPTS = {**{p: ('*.py', '*.sh', '*.ps1', '*.cmd', '*.bat', 'README.md', '*/README.md') for p in ('ufw', 'ufw-a', 'ufw-b', 'ufw-c', 'ufw-history')},
           'ghidra': ('.claude/settings.local.json',), 'binary-codegraph': ('exporter/ghidra-extension/gradle.properties',)}


class Problem(SystemExit):
    pass


LOCK = threading.Lock()
LOG = None


def say(text, quiet=False):
    line = f'{dt.datetime.now():%F %T}  {text}'
    with LOCK:
        if not quiet:
            print(line, flush=True)
        if LOG:
            LOG.write(line + '\n')
            LOG.flush()


def start_log(state, name):
    global LOG
    state.mkdir(parents=True, exist_ok=True)
    LOG = open(state / f'{name}-{dt.datetime.now():%Y%m%d-%H%M%S}.log', 'a', encoding='utf-8')
    say(f'{name}: log in {LOG.name}')


def stay_awake():
    """Windows: the computer does not go to sleep while this program runs"""
    if os.name == 'nt':
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(0x80000001))


def far(path):
    """Paths over 260 characters on Windows"""
    path = os.path.abspath(path)
    return '\\\\?\\' + path if os.name == 'nt' and not path.startswith('\\\\') else path


def gb(n):
    return f'{n / 2**30:,.2f} GB'


# ---------------------------------------------------------------- REFERENCE_PROJECTS.md

def parse_reference(text):
    """{name: path} of the tables: the first column, and what stands between backticks in the second"""
    found = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip('|').split('|')] if line.lstrip().startswith('|') else []
        if len(cells) > 1 and (m := re.search(r'`([^`]+)`', cells[1])):
            found.setdefault(cells[0].strip('`'), m[1])
    return found


def reference(given=None):
    """(file, its text) of this computer"""
    if given:
        return Path(given), Path(given).read_text(encoding='utf-8-sig')
    for name in (REFERENCE, REFERENCE + '.sample'):
        for folder in HERE.parents if HERE.name == 'tools' else (HERE, *HERE.parents):
            if (folder / name).is_file():
                return folder / name, (folder / name).read_text(encoding='utf-8-sig')
    raise Problem(f'no {REFERENCE} above {HERE}')


def folder_of(part, places):
    if part.role not in places:
        raise Problem(f'{REFERENCE} has no line "{part.role}"')
    return os.path.join(places[part.role], *part.sub.split('/')) if part.sub else places[part.role]


# ---------------------------------------------------------------- the list of files

def matches(rel, patterns):
    """Does a pattern fit the path, or a folder that it is in?"""
    pieces = rel.split('/')
    return any(fnmatch.fnmatch('/'.join(pieces[:i]), p) for p in patterns for i in range(1, len(pieces) + 1))


def walk(root, begin, skip, pool, links, anywhere=False):
    """(kind, rel, size, mtime_ns) of all below root/begin. anywhere: the patterns of skip fit a name in any folder, not only from the root"""
    def left_out(rel, name):
        return matches(rel, skip) or anywhere and any(fnmatch.fnmatch(name, p) for p in skip) or any(p.startswith('*.') and fnmatch.fnmatch(name, p) for p in skip)

    def look(rel):
        rows, below = [], []
        with os.scandir(far(os.path.join(root, rel))) as entries:
            for e in entries:
                name = f'{rel}/{e.name}' if rel else e.name
                if left_out(name, e.name) or e.name.endswith(PART_NAME):
                    continue
                if e.is_symlink() or getattr(e, 'is_junction', lambda: False)():
                    links.append(os.path.join(root, name))
                elif e.is_dir(follow_symlinks=False):
                    below.append(name)
                    rows.append(('d', name, 0, os.stat(e.path).st_mtime_ns))
                else:
                    s = os.stat(e.path)         # not e.stat(): what a folder says about a file can be out of date
                    rows.append(('f', name, s.st_size, s.st_mtime_ns))
        return rows, below
    level = [begin]
    while level:
        found = list(pool.map(look, level))
        level = []
        for rows, below in found:
            yield from rows
            level += below


def git(folder, *args, check=True):
    r = subprocess.run(['git', '--no-optional-locks', '-C', str(folder), *args], capture_output=True, text=True, encoding='utf-8', errors='replace')
    if check and r.returncode:
        raise Problem(f'git {" ".join(args)} in {folder}: {r.stderr.strip()}')
    return r.stdout


def files_of(part, root, pool, links):
    if not os.path.isdir(far(root)):
        raise Problem(f'{part.name}: no folder {root}')
    out = {}

    def add(rows):
        for kind, rel, size, mtime in rows:
            out[rel] = (kind, rel, size, mtime)

    def add_named(patterns):
        for pattern in patterns:
            hits = glob.glob(os.path.join(glob.escape(root), *pattern.split('/')), include_hidden=True) if sys.version_info >= (3, 11) else glob.glob(os.path.join(root, *pattern.split('/')))
            if not hits:
                say(f'  note: {part.name} has no {pattern}')
            for hit in hits:
                rel = os.path.relpath(hit, root).replace('\\', '/')
                if part.how == 'all' and matches(rel, part.skip):
                    continue
                s = os.stat(far(hit))
                if os.path.isdir(hit):
                    out[rel] = ('d', rel, 0, s.st_mtime_ns)
                    add(walk(root, rel, part.skip if part.how == 'all' else (), pool, links))
                else:
                    out[rel] = ('f', rel, s.st_size, s.st_mtime_ns)
    if part.how == 'all':
        add_named(part.only) if part.only else add(walk(root, '', part.skip, pool, links))
    elif part.how == 'text':
        add(r for r in walk(root, '', part.skip, pool, links, anywhere=True) if r[0] == 'f' and r[2] <= TEXT_SIZE and os.path.splitext(r[1])[1].lower() in TEXT)
        add_named(part.only)
    else:
        for rel in filter(None, git(root, 'ls-files', '-z', '--cached', '--others', '--exclude-standard').split('\0')):
            if matches(rel, part.skip):
                continue
            try:
                s = os.stat(far(os.path.join(root, rel)))
            except FileNotFoundError:
                say(f'  note: {part.name}: {rel} is in git, but not in the folder')
                continue
            if os.path.isdir(far(os.path.join(root, rel))):
                continue                        # another repository
            out[rel] = ('f', rel, s.st_size, s.st_mtime_ns)
        dot = os.path.join(root, '.git')
        if os.path.isdir(dot):
            out['.git'] = ('d', '.git', 0, os.stat(dot).st_mtime_ns)
            add(walk(root, '.git', ('*.lock',), pool, links))
        else:
            s = os.stat(dot)
            out['.git'] = ('f', '.git', s.st_size, s.st_mtime_ns)
        add_named(part.only)
    return list(out.values())


def scan(asked, only=(), without=()):
    """(head, rows) of everything that is to be copied; a row is (part, kind, rel, size, mtime_ns)"""
    file, text = reference()
    places = parse_reference(text)
    for name in (*asked, *only, *without):
        if name not in {p.name for p in PARTS}:
            raise Problem(f'no part {name}: ' + ', '.join(p.name for p in PARTS))
    parts = [p for p in PARTS if (p.name in only if only else (not p.asked or p.name in asked) and p.name not in without)]
    say(f'places from {file}')
    rows, head = [], {'format': FORMAT, 'made': f'{dt.datetime.now():%F %T}', 'computer': socket.gethostname(), 'reference': text, 'parts': [], 'links': [],
                  'folders': {p.role: places[p.role] for p in PARTS if p.role in places}}      # those that are not copied, too: finish changes their paths as well
    with cf.ThreadPoolExecutor(16) as pool:
        for n, part in enumerate(parts):
            root, links = folder_of(part, places), []
            found = files_of(part, root, pool, links)
            files = [r for r in found if r[0] == 'f']
            info = {'name': part.name, 'role': part.role, 'sub': part.sub, 'how': part.how, 'folder': root, 'whole': part.how == 'all' and not part.only, 'files': len(files), 'bytes': sum(r[2] for r in files),
                    'space': sum((r[2] + 4095) // 4096 * 4096 for r in files)}
            if part.how == 'git':
                info['head'] = git(root, 'rev-parse', 'HEAD').strip()
                info['changed'] = len(git(root, 'status', '--porcelain', '--untracked-files=no').splitlines())
                info['config'] = {k: git(root, 'config', '--get', k, check=False).strip() for k in ('core.autocrlf', 'core.longpaths')}
            head['parts'].append(info)
            head['links'] += links
            rows += ((n, *r) for r in found)
            say(f'  {part.name:17} {gb(info["bytes"]):>12} {len(files):9,} files  {root}' + (f'  ({len(links)} links left out)' if links else '')
                + (f'  at {info["head"][:8]}, {info["changed"]} changed files' if part.how == 'git' else ''))
    say(f'  {"together":17} {gb(sum(p["bytes"] for p in head["parts"])):>12} {sum(p["files"] for p in head["parts"]):9,} files; {gb(sum(p["space"] for p in head["parts"]))} on a disk with 4 KB blocks')
    return head, rows


def write_list(head, rows):
    text = json.dumps(head, ensure_ascii=False) + '\n' + ''.join(f'{n}\t{kind}\t{size}\t{mtime}\t{rel}\n' for n, kind, rel, size, mtime in rows)
    data = text.encode('utf-8', 'surrogatepass')
    return gzip.compress(data, 3), hashlib.sha256(data).hexdigest()[:16]


def read_list(data):
    raw = gzip.decompress(data)
    lines = raw.decode('utf-8', 'surrogatepass').split('\n')
    head = json.loads(lines[0])
    if head['format'] != FORMAT:
        raise Problem('the list is of another version of this script')
    rows = []
    for line in lines[1:]:
        if line:
            n, kind, size, mtime, rel = line.split('\t', 4)
            rows.append((int(n), kind, rel, int(size), int(mtime)))
    return head, rows, hashlib.sha256(raw).hexdigest()[:16]


# ---------------------------------------------------------------- the sender

class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = os.name != 'nt'       # Windows would let a second server take the same port
    data = b''
    number = key = ''
    head: dict = {}
    rows: list = []
    bytes_sent = 0
    record = None


class Handler(http.server.BaseHTTPRequestHandler):
    server: Server
    timeout = 300

    def log_message(self, form, *args):
        pass

    def allowed(self):
        if hmac.compare_digest(self.headers.get('X-Key', '').encode(), self.server.key.encode()):
            return True
        say(f'{self.client_address[0]}: wrong key')
        self.send_error(403, 'wrong key')
        return False

    def answer(self, data, kind='application/octet-stream'):
        self.send_response(200)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        if self.path == '/lan_sync.py':
            say(f'{self.client_address[0]}: takes the script')
            self.answer(Path(__file__).read_bytes(), 'text/x-python')
        elif self.path == '/list':
            if self.allowed():
                say(f'{self.client_address[0]}: takes the list')
                self.answer(self.server.data)
        else:
            self.send_error(404)

    def do_POST(self):
        if not self.allowed():
            return
        body = json.loads(self.rfile.read(int(self.headers['Content-Length'])))
        if self.path == '/report':
            say(f'{self.client_address[0]}: {body["text"]}')
            self.answer(b'ok')
        elif self.path != '/files':
            self.send_error(404)
        elif body['list'] != self.server.number:
            self.send_error(409, 'the server was started again and has another list')
        else:
            self.send_response(200)
            self.end_headers()
            try:
                self.send_files(body['rows'])
            except OSError as e:
                say(f'{self.client_address[0]}: interrupted: {e}', quiet=True)
                self.close_connection = True

    def send_files(self, numbers):
        out, sock, buffer = bytearray(), self.connection, bytearray(CHUNK)
        view, lines = memoryview(buffer), []

        def flush():
            sock.sendall(out)
            with LOCK:
                self.server.bytes_sent += len(out)
            out.clear()
        for n in numbers:
            part, _, rel, size, mtime = self.server.rows[n]
            path = os.path.join(self.server.head['parts'][part]['folder'], rel)
            try:
                file = open(far(path), 'rb', buffering=0)
            except OSError as e:
                say(f'CANNOT READ {path}: {e}')
                out += FRAME.pack(n, MISSING, 0)
                continue
            with file:
                s = os.fstat(file.fileno())
                if (s.st_size, s.st_mtime_ns) != (size, mtime):
                    say(f'CHANGED since the list was made: {path}')
                    out += FRAME.pack(n, CHANGED, 0)
                    continue
                out += FRAME.pack(n, SENT, size)
                h, left = hashlib.sha256(), size
                while left:
                    got = file.readinto(view[:min(left, CHUNK)])
                    if not got:
                        say(f'SHORTER than before: {path}')
                        raise ConnectionAbortedError('a file became shorter')       # the receiver sees an incomplete answer and asks again
                    h.update(view[:got])
                    out += view[:got]
                    left -= got
                    if len(out) >= CHUNK:
                        flush()
                out += h.digest()
                lines.append(f'{self.server.head["parts"][part]["name"]}\t{rel}\t{size}\t{h.hexdigest()}\n')
            if len(out) >= CHUNK:
                flush()
        flush()
        with LOCK:
            self.server.record.writelines(lines)
            self.server.record.flush()


def addresses():
    found = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    return sorted(a for a in found if re.match(r'(192\.168|10|172\.(1[6-9]|2\d|3[01]))\.', a)) or sorted(found)


def serve(a):
    start_log(a.state, 'serve')
    head, rows = scan(a.asked, a.only, a.without)
    for link in head['links']:
        say(f'link, left out: {link}', quiet=True)
    data, number = write_list(head, rows)
    (a.state / f'list-{number}.gz').write_bytes(data)
    server = Server((a.host or '0.0.0.0', a.port), Handler)
    server.data, server.number, server.head, server.rows, server.key = data, number, head, rows, a.key or secrets.token_hex(8)
    server.record = open(a.state / f'sent-{number}.tsv', 'a', encoding='utf-8', errors='surrogatepass')
    say(f'ready; list {number}. Stop with Ctrl+C')
    for ip in [a.host] if a.host else addresses():
        print(f'\n  on the other computer, in an empty folder:\n    curl.exe --noproxy * -O http://{ip}:{a.port}/lan_sync.py\n    python lan_sync.py pull --server {ip} --port {a.port} --key {server.key} --drive D:')
    print(flush=True)

    def watch():
        before = 0
        while True:
            time.sleep(60)
            if server.bytes_sent != before:
                say(f'sent {gb(server.bytes_sent)}, {(server.bytes_sent - before) / 60e6:.0f} MB/s')
                before = server.bytes_sent
    threading.Thread(target=watch, daemon=True).start()
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        say(f'stopped; sent {gb(server.bytes_sent)}')


# ---------------------------------------------------------------- the receiver

def groups(items, size_of):
    """Lists of up to 1000 small files, or one large one"""
    group, size = [], 0
    for item in items:
        n = size_of(item)
        if n >= LARGE:
            yield [item]
            continue
        group.append(item)
        size += n
        if size >= LARGE or len(group) >= 1000:
            yield group
            group, size = [], 0
    if group:
        yield group


def spread(function, items, threads, size_of=lambda item: 0):
    """The results of function for all items, in the order of groups. One task per group: a million tasks would take gigabytes"""
    with cf.ThreadPoolExecutor(threads) as pool:
        for results in pool.map(lambda group: [(item, function(item)) for item in group], groups(items, size_of)):
            yield from results


class Target:
    """What the receiver knows: the list, where its parts go, what was received (received.tsv, one line per file, the last one counts)"""

    def __init__(self, state):
        self.state, self.places = state, None
        self.journal = state / 'received.tsv'

    def open(self):
        if not (self.state / 'list.gz').is_file() or not (self.state / 'target.json').is_file():
            raise Problem(f'nothing was received with the state in {self.state}')
        self.head, self.rows, self.number = read_list((self.state / 'list.gz').read_bytes())
        self.places = json.loads((self.state / 'target.json').read_text(encoding='utf-8'))
        return self

    def path(self, row):
        return os.path.join(self.places[self.head['parts'][row[0]]['name']], row[2].replace('/', os.sep))

    def received(self):
        got = {}
        if self.journal.is_file():
            with open(self.journal, encoding='utf-8', errors='surrogatepass') as f:
                for line in f:
                    cells = line.rstrip('\n').split('\t')
                    if len(cells) == 5 and len(cells[4]) == 64:         # the last line can be incomplete
                        got[cells[0], cells[1]] = int(cells[2]), int(cells[3]), cells[4]
        return got

    def rewritten(self):
        """{path: copy of the file as it was received} of what finish has changed"""
        file = self.state / 'rewritten.tsv'
        return dict(line.split('\t') for line in file.read_text(encoding='utf-8').splitlines()) if file.is_file() else {}


def places_of(head, drive, own):
    out = {}
    for p in head['parts']:
        if own is not None:
            out[p['name']] = folder_of(Part(p['name'], p['role'], p['sub'], '', ''), own)
        else:
            out[p['name']] = drive.rstrip('\\/') + os.path.splitdrive(p['folder'])[1]
    return out


def folders_of(head, drive, own):
    """[old, new] of all folders that this script knows, also of those that are not copied"""
    if own is not None:
        return [[path, own[role]] for role, path in head['folders'].items() if role in own]
    return [[path, drive.rstrip('\\/') + os.path.splitdrive(path)[1]] for path in head['folders'].values()]


def ask(a, method, path, body=None):
    c = http.client.HTTPConnection(a.server, a.port, timeout=300)       # not urllib: that would use the proxy of the system
    c.request(method, path, None if body is None else json.dumps(body), {'X-Key': a.key})
    r = c.getresponse()
    if r.status != 200:
        raise Problem(f'the server answers {r.status} {r.reason}')
    return c, r


def exact(r, view):
    at = 0
    while at < len(view):
        got = r.readinto(view[at:])
        if not got:
            raise ConnectionError('the connection ended too early')
        at += got


def disk_of(path):
    path = os.path.abspath(path)
    while not os.path.isdir(path):
        path, before = os.path.dirname(path), path
        if path == before:
            raise Problem(f'no drive {path}')
    return path


def file_system(path):
    if os.name != 'nt':
        return ''
    import ctypes
    name = ctypes.create_unicode_buffer(64)
    ctypes.windll.kernel32.GetVolumeInformationW(ctypes.c_wchar_p(os.path.splitdrive(os.path.abspath(path))[0] + '\\'), None, 0, None, None, None, name, 64)
    return name.value


def pull(a):
    start_log(a.state, 'pull')
    data = ask(a, 'GET', '/list')[1].read()
    head, rows, number = read_list(data)
    own = parse_reference(Path(a.reference).read_text(encoding='utf-8-sig')) if a.reference else None
    places = places_of(head, a.drive, own)
    t = Target(a.state)
    if (a.state / 'target.json').is_file() and (old := json.loads((a.state / 'target.json').read_text(encoding='utf-8'))) and any(places.get(k, v) != v for k, v in old.items()):
        raise Problem(f'{a.state} belongs to other folders; use another --state')
    (a.state / 'list.gz').write_bytes(data)
    (a.state / 'target.json').write_text(json.dumps(places, ensure_ascii=False, indent=1), encoding='utf-8')
    (a.state / 'folders.json').write_text(json.dumps(folders_of(head, a.drive, own), ensure_ascii=False, indent=1), encoding='utf-8')
    t.open()
    say(f'list {number} of {head["computer"]}, {head["made"]}')
    for p in head['parts']:
        say(f'  {p["name"]:17} {gb(p["bytes"]):>12} {p["files"]:9,} files  {p["folder"]} -> {places[p["name"]]}')
    files = [n for n, r in enumerate(rows) if r[1] == 'f']
    names = collections.Counter(t.path(rows[n]).lower() for n in files)
    if twice := [n for n, k in names.items() if k > 1]:
        raise Problem(f'{len(twice)} files would be written twice, for example {twice[0]}')
    if (kind := file_system(next(iter(places.values())))) not in ('NTFS', 'ReFS', ''):
        raise Problem(f'the drive has the file system {kind}; times of files are kept exactly only on NTFS')
    got, changed = t.received(), t.rewritten()

    def state_of(n):
        part, _, rel, size, mtime = rows[n]
        path = t.path(rows[n])
        try:
            s = os.stat(far(path))
        except (FileNotFoundError, NotADirectoryError):
            return 'new'
        same = (s.st_size, s.st_mtime_ns) == (size, mtime)
        known = got.get((head['parts'][part]['name'], rel))
        if known and known[:2] == (size, mtime) and (same or path in changed):      # finish has changed the paths in it
            return 'done'
        return 'again' if same or known and (s.st_size, s.st_mtime_ns) == known[:2] else 'other'
    say('looking at what is here')
    states = dict(spread(state_of, files, 16))
    todo = [n for n in files if states[n] != 'done']
    other = [n for n in files if states[n] == 'other']
    need = sum((rows[n][3] + 4095) // 4096 * 4096 for n in todo)
    free = shutil.disk_usage(disk_of(next(iter(places.values())))).free
    say(f'to receive: {len(todo):,} files, {gb(sum(rows[n][3] for n in todo))}; here already: {len(files) - len(todo):,}. Free: {gb(free)}, afterwards {gb(free - need)}')
    if other and not a.replace:
        for n in other[:20]:
            say(f'  is there and is not from this script: {t.path(rows[n])}')
        raise Problem(f'{len(other)} files here are different and are not from this script. With --replace they are moved to {a.state / "replaced"} first')
    if free - need < SPARE:
        raise Problem('not enough space')
    if a.dry_run:
        return 0
    for n in other:
        part, _, rel, _, _ = rows[n]
        to = a.state / 'replaced' / head['parts'][part]['name'] / rel
        os.makedirs(far(to.parent), exist_ok=True)
        shutil.move(far(t.path(rows[n])), far(to))
        say(f'moved to {to}', quiet=True)
    return receive(a, t, todo)


def receive(a, t, todo):
    rows, head = t.rows, t.head
    made, failed = set(), {}
    total, begun = sum(rows[n][3] for n in todo), time.monotonic()
    done = {'bytes': 0, 'files': 0}
    journal = open(t.journal, 'a', encoding='utf-8', errors='surrogatepass')
    if t.journal.stat().st_size:
        journal.write('\n')             # an incomplete last line stays one
    big, small = collections.deque(), collections.deque()
    for group in groups(todo, lambda n: rows[n][3]):
        (big if rows[group[0]][3] >= LARGE else small).append(group)

    def store(r, n, buffer):
        part, _, rel, want, mtime = rows[n]
        path = far(t.path(rows[n]))
        folder = os.path.dirname(path)
        if folder not in made:
            os.makedirs(folder, exist_ok=True)
            made.add(folder)
        h, left = hashlib.sha256(), want
        with open(path + PART_NAME, 'wb', buffering=0) as f:
            while left:
                view = buffer[:min(left, CHUNK)]
                exact(r, view)
                h.update(view)
                if f.write(view) != len(view):
                    raise Problem(f'cannot write {path}')
                left -= len(view)
                with LOCK:
                    done['bytes'] += len(view)
        digest = bytearray(32)
        exact(r, memoryview(digest))
        if h.digest() != digest:
            raise ConnectionError(f'{path}: received with errors')
        os.utime(path + PART_NAME, ns=(mtime, mtime))
        os.replace(path + PART_NAME, path)
        with LOCK:
            journal.write(f'{head["parts"][part]["name"]}\t{rel}\t{want}\t{mtime}\t{h.hexdigest()}\n')
            journal.flush()

    def request(numbers, buffer):
        """Receives files; removes from numbers those that are settled"""
        c = None
        try:
            c, r = ask(a, 'POST', '/files', {'list': t.number, 'rows': numbers})
            frame = bytearray(FRAME.size)
            while numbers:
                exact(r, memoryview(frame))
                n, state, size = FRAME.unpack(frame)
                if n != numbers[0]:
                    raise ConnectionError('unexpected answer')
                if state == SENT:
                    if size != rows[n][3]:
                        raise ConnectionError('unexpected size')
                    store(r, n, buffer)
                else:
                    failed[n] = 'the sender cannot read it' if state == MISSING else 'changed on the sender since its list was made: start serve again'
                    say(f'FAILED {t.path(rows[n])}: {failed[n]}')
                with LOCK:
                    done['files'] += 1
                numbers.pop(0)
        finally:
            if c:
                c.close()

    def work(first, second):
        buffer = memoryview(bytearray(CHUNK))
        while not stop.is_set():
            try:
                numbers = first.popleft()
            except IndexError:
                try:
                    numbers = second.popleft()
                except IndexError:
                    return
            for wait in (1, 5, 15, 30, 60, None):
                try:
                    request(numbers, buffer)
                    break
                except (OSError, http.client.HTTPException) as e:
                    if stop.is_set():
                        return
                    if getattr(e, 'errno', None) == 28 or getattr(e, 'winerror', None) == 112:
                        stop.set()
                        say('STOPPED: the disk is full')
                        return
                    say(f'interrupted, {len(numbers)} files of this request are left: {e}' + (f'; again in {wait} s' if wait else ''))
                    if wait is None:
                        for n in numbers:
                            failed[n] = str(e)
                    else:
                        time.sleep(wait)
                except SystemExit as e:
                    stop.set()
                    say(f'STOPPED: {e}')
                    return
    stop = threading.Event()
    lanes = [threading.Thread(target=work, args=(big, small) if i < min(2, a.threads - 1) else (small, big), daemon=True) for i in range(a.threads)]
    for lane in lanes:
        lane.start()
    try:
        shown, before = time.monotonic(), 0
        while any(lane.is_alive() for lane in lanes):
            time.sleep(0.5)
            if (now := time.monotonic()) - shown >= 10:
                speed = (done['bytes'] - before) / (now - shown)
                average = done['bytes'] / (now - begun)
                say(f'{100 * done["bytes"] / max(total, 1):5.1f}%  {gb(done["bytes"])} of {gb(total)}  {done["files"]:,} of {len(todo):,} files  {speed / 1e6:.0f} MB/s'
                    + (f'  about {(total - done["bytes"]) / average / 60:.0f} min left' if average else ''))
                shown, before = now, done['bytes']
    except KeyboardInterrupt:
        stop.set()
        say('stopping; start pull again to go on')
        for lane in lanes:
            lane.join(20)
        return 130
    journal.close()
    if stop.is_set():
        return 1
    for part, _, rel, _, mtime in sorted((r for r in rows if r[1] == 'd'), key=lambda r: -len(r[2])):       # last: writing a file changes the time of its folder
        path = far(os.path.join(t.places[head['parts'][part]['name']], rel))
        os.makedirs(path, exist_ok=True)
        os.utime(path, ns=(mtime, mtime))
    file = t.state / 'failed.tsv'
    file.write_text(''.join(f'{t.path(rows[n])}\t{why}\n' for n, why in sorted(failed.items())), encoding='utf-8')
    took = time.monotonic() - begun
    text = f'received {len(todo) - len(failed):,} files, {gb(done["bytes"])} in {took / 60:.0f} min; failed: {len(failed)}'
    say(text + (f', see {file}. Start pull again' if failed else f'. Links that were left out: {len(head["links"])}. Next: python {Path(__file__).name} verify'))
    try:
        ask(a, 'POST', '/report', {'text': text})
    except (OSError, SystemExit):
        pass
    return 1 if failed else 0


def verify(a):
    """Every file of the list is there and has the bytes that the sender read"""
    start_log(a.state, 'verify')
    t = Target(a.state).open()
    got, changed = t.received(), t.rewritten()
    files = [r for r in t.rows if r[1] == 'f']
    total, begun, seen = sum(r[3] for r in files), time.monotonic(), {'bytes': 0, 'files': 0}
    local = threading.local()

    def check(row):
        part, _, rel, size, mtime = row
        known, path = got.get((t.head['parts'][part]['name'], rel)), t.path(row)
        why = ''
        if not known:
            why = 'not received'
        else:
            try:
                if not hasattr(local, 'buffer'):
                    local.buffer = memoryview(bytearray(4 << 20))
                h, n = hashlib.sha256(), 0
                with open(far(changed.get(path, path)), 'rb', buffering=0) as f:
                    while k := f.readinto(local.buffer):
                        h.update(local.buffer[:k])
                        n += k
                        with LOCK:
                            seen['bytes'] += k
                    s = os.fstat(f.fileno())
                if known[:2] != (size, mtime):
                    why = 'the sender has a newer one'
                elif n != size:
                    why = f'{n} bytes instead of {size}'
                elif h.hexdigest() != known[2]:
                    why = 'OTHER CONTENT'
                elif s.st_mtime_ns != mtime:
                    why = 'other time, same content'
            except FileNotFoundError:
                why = 'missing'
            except OSError as e:
                why = f'cannot be read: {e}'
        with LOCK:
            seen['files'] += 1
        return why

    over = threading.Event()

    def show():
        while not over.wait(10):
            speed = seen['bytes'] / (time.monotonic() - begun)
            say(f'{100 * seen["bytes"] / max(total, 1):5.1f}%  {seen["files"]:,} of {len(files):,} files  {speed / 1e6:.0f} MB/s' + (f'  about {(total - seen["bytes"]) / speed / 60:.0f} min left' if speed else ''))
    threading.Thread(target=show, daemon=True).start()
    bad = [(row, why) for row, why in spread(check, files, a.threads, lambda row: row[3]) if why]
    over.set()
    report = a.state / f'verify-{dt.datetime.now():%Y%m%d-%H%M%S}.tsv'
    with open(report, 'w', encoding='utf-8', errors='surrogatepass') as f:
        f.write('part\tpath\twhat\n')
        f.writelines(f'{t.head["parts"][row[0]]["name"]}\t{t.path(row)}\t{why}\n' for row, why in bad)
        # files that the sender does not have, in the parts that are copied completely
        listed, extra = {t.path(r).lower() for r in files}, []
        with cf.ThreadPoolExecutor(8) as pool:
            for p in t.head['parts']:
                if p['whole'] and os.path.isdir(far(t.places[p['name']])):
                    extra += [(p['name'], path) for kind, rel, _, _ in walk(t.places[p['name']], '', (), pool, []) if kind == 'f'
                              and (path := os.path.join(t.places[p['name']], rel.replace('/', os.sep))).lower() not in listed]
        extra = sorted(set(extra))
        f.writelines(f'{name}\t{path}\tonly here\n' for name, path in extra)
    counts = collections.Counter(row[0] for row, _ in bad)
    for n, p in enumerate(t.head['parts']):
        say(f'  {p["name"]:17} {p["files"] - counts[n]:9,} of {p["files"]:9,} files are the same' + (f'   {counts[n]} ARE NOT' if counts[n] else ''))
    say(f'{len(files) - len(bad):,} of {len(files):,} files, {gb(total)}, are as the sender read them; {len(bad)} are not; {len(extra)} are only here. '
        f'{(time.monotonic() - begun) / 60:.0f} min. List: {report}')
    for row, why in bad[:20]:
        say(f'  {why}: {t.path(row)}')
    return 1 if bad else 0


# ---------------------------------------------------------------- after the transfer

def translator(pairs):
    """A function that changes the old folders to the new ones in bytes: G:/ufw, G:\\ufw, G:\\\\ufw and /g/ufw, but not G:/ufw-a"""
    rules = []
    for old, new in sorted(pairs, key=lambda p: -len(p[0])):
        (od, oldest), (nd, newest) = ((p[0], [x for x in re.split(r'[\\/]+', p[2:]) if x]) for p in (old, new))
        between = rb'[/\\]{1,2}'
        body, end = between.join(re.escape(x.encode()) for x in oldest), rb'(?![\w-])'

        def windows(m, nd=nd, same=oldest == newest, newest=newest):
            letter = (nd.lower() if m[0][:1].islower() else nd.upper()).encode()
            return letter + (m[0][1:] if same else b':' + m[1] + m[1].join(x.encode() for x in newest))
        rules += [(re.compile(rb'(?<![A-Za-z0-9])' + od.encode() + rb':([/\\]{1,2})' + body + end, re.I), windows),
                  (re.compile(rb'(?<![\w.:])(?<!:/)/' + od.encode() + b'/' + b'/'.join(re.escape(x.encode()) for x in oldest) + end, re.I),
                   lambda m, to='/'.join(['', nd.lower(), *newest]).encode(): to)]

    def change(data):
        for rule, to in rules:
            data = rule.sub(to, data)
        return data
    return change


def finish(a):
    start_log(a.state, 'finish')
    t = Target(a.state).open()
    got = t.received()
    if lost := sum(r[1] == 'f' and got.get((t.head['parts'][r[0]]['name'], r[2]), ())[:2] != r[3:] for r in t.rows):
        raise Problem(f'{lost} files were not received yet: run pull again, then verify')
    pairs = {tuple(pair) for pair in json.loads((a.state / 'folders.json').read_text(encoding='utf-8'))}
    for m in a.map:
        old, _, new = m.partition('=')
        if not new or old[1:2] != ':' or new[1:2] != ':':
            raise Problem(f'--map {m}: OLD=NEW with drives is needed')
        pairs.add((old, new))
    change, done = translator(pairs), t.rewritten()

    def rewrite(row, new):
        path, copy = t.path(row), t.state / 'rewritten' / parts_list[row[0]]['name'] / row[2]
        with open(far(path), 'rb') as f:
            data = f.read()
        if (to := new(data)) == data:
            return False
        if path not in done:                    # the file as it was received, for verify
            os.makedirs(far(copy.parent), exist_ok=True)
            shutil.copy2(far(path), far(copy))
            done[path] = str(copy)
            with open(t.state / 'rewritten.tsv', 'a', encoding='utf-8') as f:
                f.write(f'{path}\t{copy}\n')
        with open(far(path), 'wb') as f:
            f.write(to)
        say(f'paths changed: {path}', quiet=True)
        return True
    parts_list = t.head['parts']
    problems = []

    # 1. paths in scripts
    count, left = 0, []
    olds = re.compile(rb'(?<![A-Za-z0-9])[A-Za-z]:[/\\]{1,2}[\w-]+[^\s"\'`,;)]*')
    for row in t.rows:
        name = parts_list[row[0]]['name']
        if row[1] == 'f' and any(fnmatch.fnmatch(row[2], p) for p in SCRIPTS.get(name, ())):
            count += rewrite(row, change)
            with open(far(t.path(row)), 'rb') as f:
                left += [(t.path(row), m.decode('utf-8', 'replace')) for m in set(olds.findall(f.read()))]
    drives = {n[0].lower() for _, n in pairs}
    left = [(p, m) for p, m in left if m[0].lower() not in drives]
    (t.state / 'paths-left.tsv').write_text(''.join(f'{p}\t{m}\n' for p, m in sorted(left)), encoding='utf-8')
    say(f'1. paths changed in {count} scripts; {len(left)} paths to folders that were not copied are left, see {t.state / "paths-left.tsv"}')

    # 2. git: the work trees point to each other with full paths
    for row in t.rows:
        if parts_list[row[0]]['how'] == 'git' and (row[1] == 'f' and row[2] == '.git' or re.fullmatch(r'\.git/worktrees/[^/]+/gitdir', row[2])):
            rewrite(row, change)
    for p in t.head['parts']:
        if p['how'] != 'git':
            continue
        folder = t.places[p['name']]
        try:
            for key, value in p['config'].items():      # else the same files look changed here
                if value and git(folder, 'config', '--get', key, check=False).strip() != value:
                    git(folder, 'config', '--local', key, value)
                    say(f'   {p["name"]}: git config {key} {value}')
            if os.path.isdir(os.path.join(folder, '.git')):
                git(folder, 'worktree', 'prune')
            now, changed = git(folder, 'rev-parse', 'HEAD').strip(), len(git(folder, 'status', '--porcelain', '--untracked-files=no').splitlines())
            say(f'2. {p["name"]}: at {now[:8]}, {changed} changed files (the sender: {p["head"][:8]}, {p["changed"]})')
            if (now, changed) != (p['head'], p['changed']):
                problems.append(f'{p["name"]}: git status is not as on the sender')
        except (SystemExit, OSError) as e:
            problems.append(f'{p["name"]}: {e}')

    # 3. Ghidra opens a project only for the user that is its owner (DefaultProjectData)
    user = re.split(r'[\\/]', os.environ.get('USERNAME', '').replace(' ', ''))[-1]
    owner = re.compile(rb'(NAME="OWNER"[^>]*VALUE=")([^"]*)(")')
    count = sum(rewrite(row, lambda data: owner.sub(lambda m: m[1] + user.encode() + m[3], data)) for row in t.rows if row[1] == 'f' and row[2].endswith('/project.prp')) if user else 0
    say(f'3. {count} Ghidra projects now belong to {user}')

    # 4. REFERENCE_PROJECTS.md
    file = Path(t.places['ghidra'], REFERENCE) if 'ghidra' in t.places else None
    text = change(t.head['reference'].encode()).decode()
    if file and file.exists():
        text = file.read_text(encoding='utf-8-sig')
        say(f'4. {file} is there and stays as it is')
    elif file:
        file.write_text(text, encoding='utf-8')
        say(f'4. {file} written')
    for name, path in parse_reference(text).items():
        if not os.path.exists(path):
            say(f'   {name}: {path} does not exist here')
    for tool in ('git', 'dotnet', 'java', 'ilspycmd', 'cmake'):
        if not shutil.which(tool):
            say(f'   {tool} is not in PATH')
    for text in problems:
        say(f'PROBLEM: {text}')
    say('finished' + (f', {len(problems)} problems' if problems else ''))
    return 1 if problems else 0


def main():
    for stream in (sys.stdout, sys.stderr):
        stream.reconfigure(encoding='utf-8', errors='replace')
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('--state', type=Path, default=HERE / 'lan-sync-state', help='folder for the log and the lists (beside this script)')
    sub = ap.add_subparsers(dest='command', required=True)
    for name in ('plan', 'serve'):
        p = sub.add_parser(name)
        p.add_argument('--with', dest='asked', action='append', default=[], metavar='PART', help='also: ' + ', '.join(x.name for x in PARTS if x.asked))
        p.add_argument('--only', action='append', default=[], metavar='PART', help='nothing but these')
        p.add_argument('--without', action='append', default=[], metavar='PART', help='all but these')
        if name == 'serve':
            p.add_argument('--host', help='address of the network adapter; without it all')
            p.add_argument('--port', type=int, default=PORT)
            p.add_argument('--key', help='without it a new one each time')
    p = sub.add_parser('pull')
    p.add_argument('--server', required=True)
    p.add_argument('--port', type=int, default=PORT)
    p.add_argument('--key', required=True)
    where = p.add_mutually_exclusive_group(required=True)
    where.add_argument('--drive', help='D: the same paths on this drive')
    where.add_argument('--reference', help='a REFERENCE_PROJECTS.md with the paths of this computer')
    p.add_argument('--threads', type=int, default=6)
    p.add_argument('--replace', action='store_true', help='move files that are in the way to STATE/replaced')
    p.add_argument('--dry-run', action='store_true', help='only say what would be received')
    p = sub.add_parser('verify')
    p.add_argument('--threads', type=int, default=4, help='1 for a hard disk')
    p = sub.add_parser('finish')
    p.add_argument('--map', action='append', default=[], metavar='OLD=NEW', help='another folder that is elsewhere on this computer')
    a = ap.parse_args()
    a.state = a.state.resolve()
    if a.command == 'plan':
        head, _ = scan(a.asked, a.only, a.without)
        left = [p for p in PARTS if p.asked and p.name not in a.asked]
        if left and not a.only:
            print('\nnot copied, unless named with --with: ' + '; '.join(f'{p.name} ({p.why})' for p in left))
        return 0
    stay_awake()
    return {'serve': serve, 'pull': pull, 'verify': verify, 'finish': finish}[a.command](a) or 0


if __name__ == '__main__':
    sys.exit(main())
