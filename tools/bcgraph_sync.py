#!/usr/bin/env python3
"""Dedicated LAN sync tool for D:\\bcgraph (macOS arm64 databases, .c files, iOS managed source, or full bcgraph)
and the raw macOS arm64 Unity binary. Single file, Python 3.9+, standard library only (Windows & macOS).

On the sender (this computer):

    python tools/bcgraph_sync.py plan [--with macos-work] [--with bcgraph-all] [--only PART...]
    python tools/bcgraph_sync.py serve [--with macos-work] [--port 8766]

On the receiver (another Windows PC or Mac Studio on the same LAN, in an empty state folder e.g. G:\\bcgraph-sync):

    # Windows receiver:
    curl.exe --noproxy * -O http://ADDRESS:8766/bcgraph_sync.py
    python bcgraph_sync.py pull --server ADDRESS:8766 --key KEY --drive G:
    python bcgraph_sync.py verify

    # macOS receiver (or custom paths):
    curl --noproxy '*' -O http://ADDRESS:8766/bcgraph_sync.py
    python3 bcgraph_sync.py pull --server ADDRESS:8766 --key KEY --bcgraph ~/bcgraph --inputs ~/bcgraph/inputs/macos-arm64-2022.3.62f3-96770f904ca7
    python3 bcgraph_sync.py verify

Safety features:
  - Resumable: completed files are recorded in STATE/received-<id>.tsv and skipped on retry.
  - Streaming SHA-256 check on every file; written to *.bcgsync-part and atomically renamed.
  - Smart JSON merge for data/query/artifacts.json and data/xlink/links.json so existing win64/android
    aliases on the receiver are preserved (originals backed up to STATE/backup/).
  - Never deletes files; existing non-JSON files with different content cause pull to stop unless --replace
    is given (in which case originals are moved to STATE/replaced/ first).
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import datetime as dt
import fnmatch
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
import sys
import threading
import time
from pathlib import Path
from typing import Any

FORMAT = 1
DEFAULT_PORT = 8766
HERE = Path(__file__).resolve().parent
REFERENCE = "REFERENCE_PROJECTS.md"
FRAME = struct.Struct(">IBQ")  # row_index, state, size; followed by bytes + 32-byte sha256
SENT, MISSING, CHANGED = 0, 1, 2
CHUNK = 1 << 20
BATCH_BYTES = 16 << 20
BATCH_COUNT = 500
PART_EXT = ".bcgsync-part"
SPARE = 2 << 30  # keep at least 2 GB free on receiver

MACOS_ALIAS = "macos-arm64-editor-2022.3.62f3-96770f904ca7"
MACOS_C_REL = "data/editor-decompiled-c/macos-arm64-2022.3.62f3-96770f904ca7"
MACOS_INPUT_SUB = "var/inputs/macos-arm64-2022.3.62f3-96770f904ca7"
IOS_MANAGED_PREFIX = "data/managed-source/2022.3.62f3-96770f904ca7"
IOS_MANAGED_ITEMS = (
    "IOSCommonPlayerBuildProgram.Data",
    "iOSPlayerBuildProgram",
    "UnityEditor.iOS.Extensions",
    "UnityEditor.iOS.Extensions.Common",
    "UnityEditor.iOS.Extensions.Xcode",
    "manifest-ios.json",
)
# JSON registry files that should be merged by top-level key instead of blindly overwritten
MERGE_JSON_RELS = frozenset({
    "data/query/artifacts.json",
    "data/xlink/links.json",
})

LOCK = threading.Lock()
LOG = None


class Problem(SystemExit):
    pass


def say(text: str, quiet: bool = False) -> None:
    line = f"{dt.datetime.now():%F %T}  {text}"
    with LOCK:
        if not quiet:
            print(line, flush=True)
        if LOG:
            LOG.write(line + "\n")
            LOG.flush()


def start_log(state: Path, name: str) -> None:
    global LOG
    state.mkdir(parents=True, exist_ok=True)
    LOG = open(state / f"{name}-{dt.datetime.now():%Y%m%d-%H%M%S}.log", "a", encoding="utf-8")
    say(f"{name}: log in {LOG.name}")


def stay_awake() -> None:
    if os.name == "nt":
        import ctypes
        ctypes.windll.kernel32.SetThreadExecutionState(ctypes.c_uint(0x80000001))


def far(path: str | Path) -> str:
    s = os.path.abspath(str(path))
    return "\\\\?\\" + s if os.name == "nt" and not s.startswith("\\\\") else s


def gb(n: int) -> str:
    if n >= 1 << 30:
        return f"{n / (1 << 30):,.2f} GB"
    return f"{n / (1 << 20):,.1f} MB"


def parse_reference(text: str) -> dict[str, str]:
    found: dict[str, str] = {}
    for line in text.splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")] if line.lstrip().startswith("|") else []
        if len(cells) > 1 and (m := re.search(r"`([^`]+)`", cells[1])):
            found.setdefault(cells[0].strip("`"), m[1])
    return found


def find_places(bcgraph_override: Path | None, inputs_override: Path | None) -> tuple[Path, Path]:
    places: dict[str, str] = {}
    for name in (REFERENCE, REFERENCE + ".sample"):
        for folder in (HERE, *HERE.parents):
            if (folder / name).is_file():
                places = parse_reference((folder / name).read_text(encoding="utf-8-sig"))
                break
        if places:
            break
    bcg = bcgraph_override or Path(places.get("bcgraph", r"D:\bcgraph"))
    if inputs_override:
        inp = inputs_override
    else:
        bcg_repo = Path(places.get("binary-codegraph", r"D:\codingnet\ghidra\external-repo\binary-codegraph"))
        inp = bcg_repo / MACOS_INPUT_SUB
    return bcg.resolve(), inp.resolve()


# ---------------------------------------------------------------- part discovery

def _matches_skip(rel: str, name: str, skips: tuple[str, ...]) -> bool:
    for p in skips:
        if fnmatch.fnmatch(name, p) or fnmatch.fnmatch(rel, p):
            return True
    return False


def walk_rel(root: Path, sub_rel: str, skips: tuple[str, ...] = ()) -> list[tuple[str, str, int, int]]:
    """Return [(kind, rel_posix, size, mtime_ns)] relative to root for root/sub_rel."""
    target = root / sub_rel if sub_rel else root
    if not target.exists():
        return []
    out: list[tuple[str, str, int, int]] = []
    if target.is_file():
        st = os.stat(far(target))
        out.append(("f", sub_rel.replace("\\", "/"), st.st_size, st.st_mtime_ns))
        return out

    stack = [sub_rel.replace("\\", "/")]
    while stack:
        cur = stack.pop()
        full = root / cur if cur else root
        if cur:
            out.append(("d", cur, 0, os.stat(far(full)).st_mtime_ns))
        with os.scandir(far(full)) as entries:
            for e in entries:
                if e.name.endswith(PART_EXT) or e.name.startswith((".staging-", ".retired-")):
                    continue
                rel = f"{cur}/{e.name}" if cur else e.name
                if _matches_skip(rel, e.name, skips):
                    continue
                if e.is_symlink() or getattr(e, "is_junction", lambda: False)():
                    continue
                if e.is_dir(follow_symlinks=False):
                    stack.append(rel)
                else:
                    st = os.stat(far(e.path))
                    out.append(("f", rel, st.st_size, st.st_mtime_ns))
    return out


def _find_macos_snaps(layer_dir: Path) -> list[str]:
    snaps = []
    if not layer_dir.is_dir():
        return snaps
    for d in sorted(layer_dir.iterdir()):
        mf_path = d / "manifest.json"
        if not d.is_dir() or d.name.startswith(".") or not mf_path.is_file():
            continue
        try:
            mf = json.loads(mf_path.read_text(encoding="utf-8"))
        except Exception:
            continue
        if mf.get("platform") == "macos-arm64" or (mf.get("identity") or {}).get("platform") == "macos-arm64":
            snaps.append(d.name)
    return snaps


def discover_parts(bcgraph: Path, inputs: Path) -> list[dict[str, Any]]:
    """Define syncable parts and dynamically resolve their files."""
    parts: list[dict[str, Any]] = []

    def add(name: str, role: str, root: Path, rels: list[str], why: str, *, asked: bool = False, skips: tuple[str, ...] = ()) -> None:
        parts.append({"name": name, "role": role, "root": root, "rels": rels, "why": why, "asked": asked, "skips": skips})

    # 1. macOS arm64 editor-native
    native_snaps = _find_macos_snaps(bcgraph / "data/editor-native")
    add("macos-native", "bcgraph", bcgraph, [f"data/editor-native/{s}" for s in native_snaps],
        "macOS arm64 editor-native SQLite (symbols, RTTI, vtables, Transfer fields)")

    # 2. macOS arm64 editor-decompiled
    dec_snaps = _find_macos_snaps(bcgraph / "data/editor-decompiled")
    add("macos-decompiled", "bcgraph", bcgraph, [f"data/editor-decompiled/{s}" for s in dec_snaps],
        "macOS arm64 editor-decompiled SQLite (all functions C, refs, variants, slots)")

    # 3. macOS arm64 dumped .c files
    c_rels = [MACOS_C_REL] if (bcgraph / MACOS_C_REL).is_dir() else []
    add("macos-c", "bcgraph", bcgraph, c_rels,
        "macOS arm64 all decompiled functions bucketed .c files + index.tsv")

    # 4. macOS arm64 query DB + current pointer + artifacts.json (merged on receiver)
    q_rels: list[str] = []
    q_ptr = bcgraph / f"data/query/current/{MACOS_ALIAS}.json"
    if q_ptr.is_file():
        q_cur = json.loads(q_ptr.read_text(encoding="utf-8"))
        q_snap = q_cur.get("snapshotId")
        if q_snap and (bcgraph / f"data/query/{q_snap}").is_dir():
            q_rels.append(f"data/query/{q_snap}")
        q_rels.append(f"data/query/current/{MACOS_ALIAS}.json")
        if (bcgraph / "data/query/artifacts.json").is_file():
            q_rels.append("data/query/artifacts.json")
    add("macos-query", "bcgraph", bcgraph, q_rels,
        "macOS arm64 bcgraph_query.py SQLite graph database + alias registration")

    # 5. macOS arm64 xlink + links.json (merged on receiver)
    x_rels: list[str] = []
    links_file = bcgraph / "data/xlink/links.json"
    if links_file.is_file():
        links = json.loads(links_file.read_text(encoding="utf-8"))
        if MACOS_ALIAS in links:
            xdir = links[MACOS_ALIAS].get("dir")
            if xdir and (bcgraph / f"data/xlink/{xdir}").is_dir():
                x_rels.append(f"data/xlink/{xdir}")
            x_rels.append("data/xlink/links.json")
    add("macos-xlink", "bcgraph", bcgraph, x_rels,
        "macOS arm64 cross-version xlink to 2021 Win64 typed DB")

    # 6. iOSSupport managed C# sources
    ios_rels = [f"{IOS_MANAGED_PREFIX}/{it}" for it in IOS_MANAGED_ITEMS if (bcgraph / IOS_MANAGED_PREFIX / it).exists()]
    add("ios-managed", "bcgraph", bcgraph, ios_rels,
        "iOSSupport managed C# decompiled sources (UnityEditor.iOS.Extensions*, iOSPlayerBuildProgram)")

    # 7. Raw macOS arm64 Unity binary + nm table + iOSSupport DLLs
    inp_rels = [""] if inputs.is_dir() else []
    add("arm64-binary", "inputs", inputs, inp_rels,
        "Raw macOS arm64 Unity executable (78.2 MB), UnityEditor.iOS.Native.dylib, nm table & iOS DLLs")

    # 8. Optional: Ghidra project & export work dir
    work_rels = [f"work/{d.name}" for d in sorted((bcgraph / "work").glob("macos-arm64-editor-2022.3.62f3-*")) if d.is_dir()] if (bcgraph / "work").is_dir() else []
    add("macos-work", "bcgraph", bcgraph, work_rels,
        "Ghidra headless project (.gpr/.rep) and export artifacts for macOS arm64 Unity",
        asked=True, skips=("*.lock*", "tmp*.ps", "ghidra-project"))

    # 9. Optional: Entire D:\bcgraph
    add("bcgraph-all", "bcgraph", bcgraph, [""] if bcgraph.is_dir() else [],
        "Entire bcgraph directory (all win64, android, and macOS databases/exports/work)",
        asked=True, skips=("*.lock*", "tmp*.ps"))

    return parts


def scan(bcgraph: Path, inputs: Path, asked: list[str], only: list[str], without: list[str]) -> tuple[dict[str, Any], list[tuple[int, str, str, int, int]]]:
    all_parts = discover_parts(bcgraph, inputs)
    valid = {p["name"] for p in all_parts}
    for nm in (*asked, *only, *without):
        if nm not in valid:
            raise Problem(f"Unknown part {nm!r}. Valid parts: {', '.join(sorted(valid))}")

    selected = [
        p for p in all_parts
        if (p["name"] in only if only else (not p["asked"] or p["name"] in asked) and p["name"] not in without)
    ]
    # If bcgraph-all is requested, avoid duplicating bcgraph sub-parts
    if any(p["name"] == "bcgraph-all" for p in selected):
        selected = [p for p in selected if p["role"] != "bcgraph" or p["name"] == "bcgraph-all"]

    head: dict[str, Any] = {
        "format": FORMAT,
        "made": f"{dt.datetime.now():%F %T}",
        "computer": socket.gethostname(),
        "bcgraph": str(bcgraph),
        "inputs": str(inputs),
        "parts": [],
    }
    rows: list[tuple[int, str, str, int, int]] = []
    seen_files: set[tuple[str, str]] = set()

    say(f"Scanning bcgraph={bcgraph}, inputs={inputs}")
    for p in selected:
        p_idx = len(head["parts"])
        collected: list[tuple[str, str, int, int]] = []
        for rel in p["rels"]:
            for item in walk_rel(p["root"], rel, p["skips"]):
                k = (p["role"], item[1])
                if k in seen_files:
                    continue
                seen_files.add(k)
                collected.append(item)
        files = [r for r in collected if r[0] == "f"]
        total_bytes = sum(r[2] for r in files)
        info = {
            "name": p["name"],
            "role": p["role"],
            "folder": str(p["root"]),
            "files": len(files),
            "bytes": total_bytes,
            "ready": bool(files),
            "why": p["why"],
        }
        head["parts"].append(info)
        for item in collected:
            rows.append((p_idx, *item))
        status = f"{gb(total_bytes):>10}  {len(files):8,} files" if files else "   (NOT READY YET)"
        say(f"  {p['name']:18} {status}  {p['why']}")

    tot_f = sum(x["files"] for x in head["parts"])
    tot_b = sum(x["bytes"] for x in head["parts"])
    say(f"  {'TOTAL':18} {gb(tot_b):>10}  {tot_f:8,} files")
    return head, rows


def pack_list(head: dict[str, Any], rows: list[tuple[int, str, str, int, int]]) -> tuple[bytes, str]:
    text = json.dumps(head, ensure_ascii=False) + "\n" + "".join(
        f"{p}\t{kind}\t{sz}\t{mt}\t{rel}\n" for p, kind, rel, sz, mt in rows
    )
    raw = text.encode("utf-8", "surrogatepass")
    return gzip.compress(raw, 3), hashlib.sha256(raw).hexdigest()[:16]


def unpack_list(data: bytes) -> tuple[dict[str, Any], list[tuple[int, str, str, int, int]], str]:
    raw = gzip.decompress(data)
    lines = raw.decode("utf-8", "surrogatepass").split("\n")
    head = json.loads(lines[0])
    if head.get("format") != FORMAT:
        raise Problem("List format version mismatch")
    rows = []
    for ln in lines[1:]:
        if ln:
            p, kind, sz, mt, rel = ln.split("\t", 4)
            rows.append((int(p), kind, rel, int(sz), int(mt)))
    return head, rows, hashlib.sha256(raw).hexdigest()[:16]


# ---------------------------------------------------------------- sender HTTP server

class SyncServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    request_queue_size = 64
    allow_reuse_address = os.name != "nt"
    data: bytes = b""
    list_id: str = ""
    key: str = ""
    head: dict[str, Any] = {}
    rows: list[tuple[int, str, str, int, int]] = []
    bytes_sent: int = 0
    record = None


class SyncHandler(http.server.BaseHTTPRequestHandler):
    server: SyncServer
    timeout = 300

    def log_message(self, fmt: str, *args: Any) -> None:
        pass

    def _auth(self) -> bool:
        if hmac.compare_digest(self.headers.get("X-Key", "").encode(), self.server.key.encode()):
            return True
        say(f"{self.client_address[0]}: rejected (wrong key)")
        self.send_error(403, "wrong key")
        return False

    def _send(self, payload: bytes, ctype: str = "application/octet-stream") -> None:
        self.send_response(200)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    def do_GET(self) -> None:
        if self.path == "/bcgraph_sync.py":
            say(f"{self.client_address[0]}: downloaded bcgraph_sync.py")
            self._send(Path(__file__).read_bytes(), "text/x-python")
        elif self.path == "/list":
            if self._auth():
                say(f"{self.client_address[0]}: requested file list ({self.server.list_id})")
                self._send(self.server.data)
        else:
            self.send_error(404)

    def do_POST(self) -> None:
        if not self._auth():
            return
        body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        if self.path == "/report":
            say(f"{self.client_address[0]}: {body['text']}")
            self._send(b"ok")
        elif self.path != "/files":
            self.send_error(404)
        elif body.get("list") != self.server.list_id:
            self.send_error(409, "server restarted with a different list")
        else:
            self.send_response(200)
            self.end_headers()
            try:
                self._stream_files(body["rows"])
            except OSError as e:
                say(f"{self.client_address[0]}: stream interrupted: {e}", quiet=True)
                self.close_connection = True

    def _stream_files(self, indices: list[int]) -> None:
        out, sock, buf = bytearray(), self.connection, bytearray(CHUNK)
        view, lines = memoryview(buf), []

        def flush() -> None:
            if not out:
                return
            sock.sendall(out)
            with LOCK:
                self.server.bytes_sent += len(out)
            out.clear()

        for idx in indices:
            p_idx, _, rel, size, mtime = self.server.rows[idx]
            part = self.server.head["parts"][p_idx]
            path = os.path.join(part["folder"], *rel.split("/"))
            try:
                f = open(far(path), "rb", buffering=0)
            except OSError as e:
                say(f"CANNOT READ {path}: {e}")
                out += FRAME.pack(idx, MISSING, 0)
                continue
            with f:
                st = os.fstat(f.fileno())
                if (st.st_size, st.st_mtime_ns) != (size, mtime):
                    say(f"CHANGED since scan: {path}")
                    out += FRAME.pack(idx, CHANGED, 0)
                    continue
                out += FRAME.pack(idx, SENT, size)
                h, left = hashlib.sha256(), size
                while left:
                    got = f.readinto(view[:min(left, CHUNK)])
                    if not got:
                        raise ConnectionAbortedError(f"short read on {path}")
                    h.update(view[:got])
                    out += view[:got]
                    left -= got
                    if len(out) >= CHUNK:
                        flush()
                out += h.digest()
                lines.append(f"{part['name']}\t{rel}\t{size}\t{h.hexdigest()}\n")
            if len(out) >= CHUNK:
                flush()
        flush()
        if lines and self.server.record:
            with LOCK:
                self.server.record.writelines(lines)
                self.server.record.flush()


def lan_ips() -> list[str]:
    ips = {a[4][0] for a in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)}
    lan = sorted(ip for ip in ips if re.match(r"(192\.168|10|172\.(1[6-9]|2\d|3[01]))\.", ip))
    return lan or sorted(ips)


def cmd_plan(a: argparse.Namespace) -> int:
    bcg, inp = find_places(a.bcgraph, a.inputs)
    head, _ = scan(bcg, inp, a.asked, a.only, a.without)
    not_ready = [p["name"] for p in head["parts"] if not p["ready"]]
    if not_ready:
        say("Note: parts not yet present on disk (will be included once built): " + ", ".join(not_ready))
    return 0


def cmd_serve(a: argparse.Namespace) -> int:
    stay_awake()
    start_log(a.state, "serve")
    bcg, inp = find_places(a.bcgraph, a.inputs)
    head, rows = scan(bcg, inp, a.asked, a.only, a.without)
    data, list_id = pack_list(head, rows)
    (a.state / f"list-{list_id}.gz").write_bytes(data)

    srv = SyncServer((a.host or "0.0.0.0", a.port), SyncHandler)
    srv.data, srv.list_id, srv.head, srv.rows = data, list_id, head, rows
    srv.key = a.key or secrets.token_hex(8)
    srv.record = open(a.state / f"sent-{list_id}.tsv", "a", encoding="utf-8", errors="surrogatepass")

    say(f"Serving list {list_id} on port {a.port} (Ctrl+C to stop)")
    for ip in ([a.host] if a.host else lan_ips()):
        print(
            f"\n  [Windows receiver, e.g. syncing to G:]\n"
            f"    curl.exe --noproxy * -O http://{ip}:{a.port}/bcgraph_sync.py\n"
            f"    python bcgraph_sync.py pull --server {ip}:{a.port} --key {srv.key} --drive G:\n"
            f"    python bcgraph_sync.py verify\n\n"
            f"  [macOS receiver (e.g. Mac Studio)]\n"
            f"    curl --noproxy '*' -O http://{ip}:{a.port}/bcgraph_sync.py\n"
            f"    python3 bcgraph_sync.py pull --server {ip}:{a.port} --key {srv.key} \\\n"
            f"      --bcgraph /Users/mangix/bcgraph \\\n"
            f"      --inputs /Users/mangix/bcgraph/inputs/macos-arm64-2022.3.62f3-96770f904ca7\n"
            f"    python3 bcgraph_sync.py verify\n",
            flush=True,
        )

    def watch() -> None:
        prev = 0
        while True:
            time.sleep(30)
            cur = srv.bytes_sent
            if cur != prev:
                say(f"sent {gb(cur)} ({(cur - prev) / 30e6:.1f} MB/s)")
                prev = cur

    threading.Thread(target=watch, daemon=True).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        say(f"stopped; total sent {gb(srv.bytes_sent)}")
    return 0


# ---------------------------------------------------------------- receiver pull & verify

def _http_conn(server: str) -> http.client.HTTPConnection:
    host, _, port_s = server.rpartition(":")
    if not host:
        host, port = server, DEFAULT_PORT
    else:
        port = int(port_s)
    return http.client.HTTPConnection(host, port, timeout=300)


def _recv_exact(resp: http.client.HTTPResponse, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = resp.read(n - len(buf))
        if not chunk:
            raise ConnectionError("unexpected EOF from server")
        buf.extend(chunk)
    return bytes(buf)


def _resolve_target_roots(head: dict[str, Any], a: argparse.Namespace) -> dict[str, Path]:
    if a.drive:
        drv = a.drive.rstrip(":\\/") + ":"
        def remap(src: str) -> Path:
            if len(src) >= 2 and src[1] == ":":
                return Path(drv + src[2:])
            raise Problem(f"Cannot remap non-drive path {src!r} with --drive; use --bcgraph / --inputs")
        bcg = a.bcgraph or remap(head["bcgraph"])
        inp = a.inputs or remap(head["inputs"])
        return {"bcgraph": bcg.resolve(), "inputs": inp.resolve()}
    if not a.bcgraph:
        raise Problem("Specify either --drive <X:> (Windows) or --bcgraph <dir> [--inputs <dir>]")
    bcg = a.bcgraph.resolve()
    inp = (a.inputs or (bcg / "inputs/macos-arm64-2022.3.62f3-96770f904ca7")).resolve()
    return {"bcgraph": bcg, "inputs": inp}


def _merge_json_file(dst: Path, incoming_bytes: bytes, backup_dir: Path) -> None:
    """Merge top-level JSON dict keys from incoming_bytes into existing dst JSON without losing other keys."""
    incoming = json.loads(incoming_bytes.decode("utf-8"))
    if dst.is_file():
        existing = json.loads(dst.read_text(encoding="utf-8"))
        if isinstance(existing, dict) and isinstance(incoming, dict):
            backup_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy2(far(dst), far(backup_dir / f"{dst.name}.{int(time.time())}.bak"))
            merged = {**existing, **incoming}
            out = (json.dumps(merged, ensure_ascii=False, indent=2) + "\n").encode("utf-8")
            tmp = dst.with_name(dst.name + PART_EXT)
            tmp.write_bytes(out)
            os.replace(far(tmp), far(dst))
            say(f"merged JSON registry {dst} (keys now: {sorted(merged.keys())})")
            return
    tmp = dst.with_name(dst.name + PART_EXT)
    tmp.write_bytes(incoming_bytes)
    os.replace(far(tmp), far(dst))


def cmd_pull(a: argparse.Namespace) -> int:
    stay_awake()
    start_log(a.state, "pull")
    conn = _http_conn(a.server)
    conn.request("GET", "/list", headers={"X-Key": a.key})
    resp = conn.getresponse()
    if resp.status != 200:
        raise Problem(f"GET /list failed: {resp.status} {resp.reason}")
    raw_list = resp.read()
    conn.close()

    head, rows, list_id = unpack_list(raw_list)
    roots = _resolve_target_roots(head, a)
    say(f"List {list_id} from {head['computer']} ({head['made']}):")
    for role, rpath in roots.items():
        say(f"  target {role:8} -> {rpath}")
    for p in head["parts"]:
        say(f"  part {p['name']:18} {gb(p['bytes']):>10}  {p['files']:8,} files")

    (a.state / "current.json").write_text(
        json.dumps({"listId": list_id, "server": a.server, "roots": {k: str(v) for k, v in roots.items()}}, indent=2) + "\n",
        encoding="utf-8",
    )
    (a.state / f"list-{list_id}.gz").write_bytes(raw_list)

    # Check free space on target disks
    total_need = sum(p["bytes"] for p in head["parts"])
    checked_anchors = set()
    for rpath in roots.values():
        rpath.mkdir(parents=True, exist_ok=True)
        anc = os.path.abspath(str(rpath))
        if anc not in checked_anchors:
            free = shutil.disk_usage(anc).free
            if free - total_need < SPARE:
                raise Problem(f"Not enough free space on {rpath}: free={gb(free)}, need={gb(total_need)} + {gb(SPARE)} spare")
            checked_anchors.add(anc)

    # Create directories first
    for p_idx, kind, rel, _, _ in rows:
        if kind == "d":
            role = head["parts"][p_idx]["role"]
            (roots[role] / rel).mkdir(parents=True, exist_ok=True)

    # Load already-received set for resume
    rec_path = a.state / f"received-{list_id}.tsv"
    received: dict[int, tuple[int, str]] = {}
    if rec_path.is_file():
        for ln in rec_path.read_text(encoding="utf-8", errors="surrogatepass").splitlines():
            if not ln:
                continue
            r_idx_s, sz_s, sha = ln.split("\t", 2)
            received[int(r_idx_s)] = (int(sz_s), sha)

    # Build todo list & check conflicts
    todo: list[int] = []
    conflicts: list[str] = []
    for idx, (p_idx, kind, rel, size, mtime) in enumerate(rows):
        if kind != "f":
            continue
        role = head["parts"][p_idx]["role"]
        dst = roots[role] / rel
        if idx in received and dst.is_file() and os.stat(far(dst)).st_size == size:
            continue
        if dst.is_file():
            if role == "bcgraph" and rel in MERGE_JSON_RELS:
                todo.append(idx)
                continue
            st = os.stat(far(dst))
            if (st.st_size, st.st_mtime_ns) == (size, mtime):
                # Already identical size & mtime; skip without overwriting
                continue
            if not a.replace:
                conflicts.append(str(dst))
                continue
        todo.append(idx)

    if conflicts:
        say(f"Refusing to overwrite {len(conflicts)} existing file(s) (pass --replace to back up & overwrite):")
        for c in conflicts[:20]:
            say(f"  {c}")
        return 1

    todo_bytes = sum(rows[i][3] for i in todo)
    say(f"Files to pull: {len(todo):,} ({gb(todo_bytes)}), already present/skipped: {sum(1 for r in rows if r[1] == 'f') - len(todo):,}")
    if not todo:
        say("Nothing to transfer — already up to date!")
        return 0

    # Group into batches (large files get their own batch; small files batched up to BATCH_BYTES / BATCH_COUNT)
    batches: list[list[int]] = []
    cur_batch: list[int] = []
    cur_sz = 0
    for idx in todo:
        sz = rows[idx][3]
        if sz >= BATCH_BYTES:
            batches.append([idx])
        else:
            if cur_batch and (cur_sz + sz > BATCH_BYTES or len(cur_batch) >= BATCH_COUNT):
                batches.append(cur_batch)
                cur_batch, cur_sz = [], 0
            cur_batch.append(idx)
            cur_sz += sz
    if cur_batch:
        batches.append(cur_batch)

    rec_lock = threading.Lock()
    rec_f = open(rec_path, "a", encoding="utf-8", errors="surrogatepass")
    stats = {"files": 0, "bytes": 0, "missing": 0, "changed": 0}
    t0 = time.monotonic()
    last_log = [t0]

    def pull_batch(batch: list[int]) -> None:
        c = _http_conn(a.server)
        try:
            body = json.dumps({"list": list_id, "rows": batch}).encode("utf-8")
            c.request("POST", "/files", body=body, headers={"X-Key": a.key, "Content-Type": "application/json", "Content-Length": str(len(body))})
            r = c.getresponse()
            if r.status != 200:
                raise RuntimeError(f"POST /files failed: {r.status} {r.reason}")
            rec_lines: list[str] = []
            for _ in range(len(batch)):
                idx, state, sz = FRAME.unpack(_recv_exact(r, FRAME.size))
                if state == MISSING:
                    with rec_lock:
                        stats["missing"] += 1
                    continue
                if state == CHANGED:
                    with rec_lock:
                        stats["changed"] += 1
                    continue
                p_idx, _, rel, exp_sz, mtime = rows[idx]
                assert sz == exp_sz
                role = head["parts"][p_idx]["role"]
                dst = roots[role] / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                is_merge = (role == "bcgraph" and rel in MERGE_JSON_RELS)

                h = hashlib.sha256()
                if is_merge:
                    payload = _recv_exact(r, sz)
                    h.update(payload)
                    digest = _recv_exact(r, 32)
                    if h.digest() != digest:
                        raise RuntimeError(f"SHA-256 mismatch on {rel}")
                    with rec_lock:
                        _merge_json_file(dst, payload, a.state / "backup")
                else:
                    part_dst = dst.with_name(dst.name + PART_EXT)
                    left = sz
                    with open(far(part_dst), "wb") as out_f:
                        while left:
                            chunk = r.read(min(left, CHUNK))
                            if not chunk:
                                raise ConnectionError(f"EOF mid-file on {rel}")
                            h.update(chunk)
                            out_f.write(chunk)
                            left -= len(chunk)
                    digest = _recv_exact(r, 32)
                    if h.digest() != digest:
                        os.unlink(far(part_dst))
                        raise RuntimeError(f"SHA-256 mismatch on {rel}")
                    os.utime(far(part_dst), ns=(mtime, mtime))
                    if dst.is_file() and a.replace:
                        rep = a.state / "replaced" / role / rel
                        rep.parent.mkdir(parents=True, exist_ok=True)
                        os.replace(far(dst), far(rep))
                    os.replace(far(part_dst), far(dst))

                rec_lines.append(f"{idx}\t{sz}\t{h.hexdigest()}\n")
                with rec_lock:
                    stats["files"] += 1
                    stats["bytes"] += sz
                    now = time.monotonic()
                    if now - last_log[0] >= 10:
                        rate = stats["bytes"] / 1e6 / max(now - t0, 0.01)
                        say(f"progress: {stats['files']:,}/{len(todo):,} files, {gb(stats['bytes'])}/{gb(todo_bytes)} ({rate:.1f} MB/s)")
                        last_log[0] = now
            if rec_lines:
                with rec_lock:
                    rec_f.writelines(rec_lines)
                    rec_f.flush()
        finally:
            c.close()

    try:
        with cf.ThreadPoolExecutor(max_workers=a.workers) as pool:
            futs = [pool.submit(pull_batch, b) for b in batches]
            for fut in cf.as_completed(futs):
                fut.result()
    finally:
        rec_f.close()

    dt_s = max(time.monotonic() - t0, 0.01)
    summary = f"DONE: {stats['files']:,} files, {gb(stats['bytes'])} in {dt_s:.1f}s ({stats['bytes'] / 1e6 / dt_s:.1f} MB/s); missing={stats['missing']}, changed={stats['changed']}"
    say(summary)
    try:
        c = _http_conn(a.server)
        b = json.dumps({"text": summary}).encode("utf-8")
        c.request("POST", "/report", body=b, headers={"X-Key": a.key, "Content-Type": "application/json", "Content-Length": str(len(b))})
        c.getresponse().read()
        c.close()
    except Exception:
        pass
    return 1 if (stats["missing"] or stats["changed"]) else 0


def cmd_verify(a: argparse.Namespace) -> int:
    start_log(a.state, "verify")
    cur = json.loads((a.state / "current.json").read_text(encoding="utf-8"))
    list_id = cur["listId"]
    roots = {k: Path(v) for k, v in cur["roots"].items()}
    head, rows, _ = unpack_list((a.state / f"list-{list_id}.gz").read_bytes())

    rec_path = a.state / f"received-{list_id}.tsv"
    expected: dict[int, tuple[int, str]] = {}
    for ln in rec_path.read_text(encoding="utf-8", errors="surrogatepass").splitlines():
        if ln:
            idx_s, sz_s, sha = ln.split("\t", 2)
            expected[int(idx_s)] = (int(sz_s), sha)

    bad = 0
    checked = 0
    t0 = time.monotonic()

    def check_one(item: tuple[int, tuple[int, str]]) -> str | None:
        idx, (sz, sha) = item
        p_idx, _, rel, _, _ = rows[idx]
        role = head["parts"][p_idx]["role"]
        dst = roots[role] / rel
        if role == "bcgraph" and rel in MERGE_JSON_RELS:
            if not dst.is_file():
                return f"MISSING merged JSON {dst}"
            json.loads(dst.read_text(encoding="utf-8"))
            return None
        if not dst.is_file():
            return f"MISSING {dst}"
        if os.stat(far(dst)).st_size != sz:
            return f"SIZE MISMATCH {dst}"
        h = hashlib.sha256()
        with open(far(dst), "rb") as f:
            for chunk in iter(lambda: f.read(CHUNK), b""):
                h.update(chunk)
        if h.hexdigest() != sha:
            return f"SHA-256 MISMATCH {dst}"
        return None

    with cf.ThreadPoolExecutor(max_workers=8) as pool:
        for err in pool.map(check_one, expected.items()):
            checked += 1
            if err:
                bad += 1
                say(err)

    say(f"VERIFY: checked {checked:,} files in {time.monotonic() - t0:.1f}s, {bad} damaged")
    return 1 if bad else 0


def _add_common_args(parser: argparse.ArgumentParser, *, is_sub: bool) -> None:
    if is_sub:
        parser.add_argument("--state", type=Path, default=argparse.SUPPRESS, help="State/log directory (default: .bcgraph-sync)")
        parser.add_argument("--bcgraph", type=Path, default=argparse.SUPPRESS, help="Override bcgraph directory")
        parser.add_argument("--inputs", type=Path, default=argparse.SUPPRESS, help="Override macOS arm64 inputs directory")
    else:
        parser.add_argument("--state", type=Path, default=Path(".bcgraph-sync"), help="State/log directory (default: .bcgraph-sync)")
        parser.add_argument("--bcgraph", type=Path, default=None, help="Override bcgraph directory (sender default: REFERENCE_PROJECTS.md or D:\\bcgraph)")
        parser.add_argument("--inputs", type=Path, default=None, help="Override macOS arm64 inputs directory (sender default: <binary-codegraph>/var/inputs/...)")


def main() -> int:
    ap = argparse.ArgumentParser(description="Dedicated LAN sync tool for D:\\bcgraph & macOS arm64 Unity binary")
    _add_common_args(ap, is_sub=False)
    sub = ap.add_subparsers(dest="cmd", required=True)

    for name in ("plan", "serve"):
        s = sub.add_parser(name)
        _add_common_args(s, is_sub=True)
        s.add_argument("--with", dest="asked", action="append", default=[], help="Include optional part (macos-work, bcgraph-all)")
        s.add_argument("--only", action="append", default=[], help="Sync only named part(s)")
        s.add_argument("--without", action="append", default=[], help="Exclude named part(s)")
        if name == "serve":
            s.add_argument("--host", default="")
            s.add_argument("--port", type=int, default=DEFAULT_PORT)
            s.add_argument("--key", default="")

    p = sub.add_parser("pull")
    _add_common_args(p, is_sub=True)
    p.add_argument("--server", required=True, help="HOST or HOST:PORT")
    p.add_argument("--key", required=True)
    p.add_argument("--drive", help="Windows drive letter (e.g. G:) to mirror sender paths")
    p.add_argument("--workers", type=int, default=8)
    p.add_argument("--replace", action="store_true", help="Back up and overwrite differing existing files")

    v = sub.add_parser("verify")
    _add_common_args(v, is_sub=True)

    a = ap.parse_args()
    if a.cmd == "plan":
        return cmd_plan(a)
    if a.cmd == "serve":
        return cmd_serve(a)
    if a.cmd == "pull":
        return cmd_pull(a)
    return cmd_verify(a)


if __name__ == "__main__":
    sys.exit(main())
