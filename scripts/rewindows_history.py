"""Feed one module's whole Windows history into ReWindows, oldest build first.

Where the files come from: winbindex (https://winbindex.m417z.com) lists every version of a
Windows file that shipped in a Windows 10 or 11 update, with its timestamp and image size.
Those two name the file on Microsoft's symbol server, which serves the binary itself; the
binary names its PDB, which the symbol server serves too.

For each Windows build, in build-number order, this fetches the binary and PDB the build
shipped (each distinct binary once), runs `windissect extract`, and hands the IR to
`rewindows_feed.py publish`. A binary's files are deleted once no later build needs them,
so the disk holds a handful of binaries at a time.

Build-number order is not release order: Windows 10 updates kept shipping after Windows 11
began. Ordering by number keeps each module's history linear; the ledger records the
actual mapping.

Usage:
    python rewindows_history.py dxgi.dll [--arch amd64] [--limit N] --remote-root DIR --state DIR
    python rewindows_history.py dxgi.dll --plan        # list what would be fed, fetch nothing

Every run writes timings to `<state>/timings/<module>.jsonl`.
"""

import argparse
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
WINBINDEX = "https://winbindex.m417z.com/data/by_filename_compressed/{name}.json.gz"
SYMBOLS = "https://msdl.microsoft.com/download/symbols"
MACHINES = {"amd64": 0x8664, "x86": 0x14C, "arm64": 0xAA64}
# The base (RTM) build of each release; updates carry their own full build number.
RELEASES = {
    "1507": "10240", "1511": "10586", "1607": "14393", "1703": "15063", "1709": "16299",
    "1803": "17134", "1809": "17763", "1903": "18362", "1909": "18363", "2004": "19041",
    "20H2": "19042", "21H1": "19043", "21H2": "19044", "22H2": "19045",
    "11-21H2": "22000", "11-22H2": "22621", "11-23H2": "22631", "11-24H2": "26100",
    "11-25H2": "26200",
}
FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}\.(dll|exe|sys|efi|ocx|cpl|drv|winmd)$", re.I)
USER_AGENT = "Microsoft-Symbol-Server/10.0.0.0"


def windissect():
    exe = "windissect.exe" if os.name == "nt" else "windissect"
    built = os.path.join(ROOT, "target", "release", exe)
    return built if os.path.isfile(built) else exe


class Unavailable(Exception):
    """The symbol server has no copy of this binary (a 404, not a network failure)."""


def fetch(url, dest, attempts=4):
    """Download `url` to `dest`; retries transient failures. Returns False on a 404."""
    for attempt in range(1, attempts + 1):
        try:
            request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(request, timeout=120) as response, open(dest + ".part", "wb") as out:
                shutil.copyfileobj(response, out, length=1024 * 1024)
            os.replace(dest + ".part", dest)
            return True
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return False
            if attempt == attempts:
                raise
        except (urllib.error.URLError, TimeoutError, ConnectionError):
            if attempt == attempts:
                raise
        time.sleep(10 * attempt)
    return False


def windows_tuple(build):
    return tuple(int(part) for part in build.split("."))


def plan(name, arch, cache):
    """[(windows build, sha256, fileInfo)] for every build that shipped `name`, oldest first."""
    index_path = os.path.join(cache, f"{name.lower()}.winbindex.json.gz")
    if not os.path.isfile(index_path) or time.time() - os.path.getmtime(index_path) > 86400:
        if not fetch(WINBINDEX.format(name=name.lower()), index_path):
            raise RuntimeError(f"winbindex has no {name}")
    with gzip.open(index_path, "rt", encoding="utf-8") as f:
        index = json.load(f)
    machine = MACHINES[arch]
    events = {}
    for sha, entry in index.items():
        info = entry.get("fileInfo", {})
        if info.get("machineType") != machine or "timestamp" not in info or "virtualSize" not in info:
            continue
        for release, updates in entry.get("windowsVersions", {}).items():
            for update, details in updates.items():
                if update == "BASE":
                    base = RELEASES.get(release)
                    if not base:
                        continue
                    build = f"10.0.{base}.0"
                else:
                    version = details.get("updateInfo", {}).get("releaseVersion", "")
                    if not re.match(r"^\d+\.\d+$", version):
                        continue
                    build = f"10.0.{version}"
                # One build ships one version of a file per architecture; if winbindex lists
                # two (an update re-released), the first seen wins and the clash is logged.
                if build in events and events[build][0] != sha:
                    print(f"  note: {build} lists two {name} binaries; keeping {events[build][0][:12]}")
                    continue
                events[build] = (sha, info)
    return sorted(((b, s, i) for b, (s, i) in events.items()), key=lambda e: windows_tuple(e[0]))


def acquire(name, info, folder):
    """Fetch the binary and its PDB into `folder`. Returns (binary, pdb or None)."""
    os.makedirs(folder, exist_ok=True)
    binary = os.path.join(folder, name)
    if not os.path.isfile(binary):
        code = f"{info['timestamp']:08X}{info['virtualSize']:x}"
        if not fetch(f"{SYMBOLS}/{name}/{code}/{name}", binary):
            raise Unavailable(f"the symbol server has no {name} {code}")
    report = subprocess.run([windissect(), "symbols", binary, "--json"], capture_output=True, text=True)
    pdb = None
    if report.returncode == 0:
        rows = json.loads(report.stdout or "[]")
        rows = rows if isinstance(rows, list) else rows.get("files", [])
        url = next((r.get("url") for r in rows if isinstance(r, dict) and r.get("url")), None)
        if url:
            pdb = os.path.join(folder, os.path.basename(url))
            if not os.path.isfile(pdb) and not fetch(url, pdb):
                pdb = None
    return binary, pdb


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("name", help="file name, e.g. dxgi.dll")
    ap.add_argument("--arch", default="amd64", choices=sorted(MACHINES))
    ap.add_argument("--limit", type=int, default=0, help="stop after this many Windows builds")
    ap.add_argument("--plan", action="store_true", help="list the builds, fetch nothing")
    ap.add_argument("--remote-root", help="stage in local bare repos (passed to the feed)")
    ap.add_argument("--state", default=os.path.join(os.path.expanduser("~"), ".rewindows"))
    ap.add_argument("--work", help="scratch folder (default: a temp folder)")
    ap.add_argument("--module", help="repo name (default: the file name without its extension)")
    ap.add_argument("--update", action="store_true",
                    help="add builds shipped since the module was archived, on top of what is published")
    args = ap.parse_args()

    if not FILE_NAME.match(args.name):
        print(f"{args.name!r} does not look like a Windows file name", file=sys.stderr)
        return 2
    module = args.module or os.path.splitext(args.name)[0]
    cache = os.path.join(args.state, "winbindex")
    os.makedirs(cache, exist_ok=True)
    events = plan(args.name, args.arch, cache)
    # Builds the ledger already has need no download: this makes a re-run resume, and an
    # --update run fetch only what Windows shipped since.
    known = set()
    ledger = os.path.join(args.state, "ledger", f"{module.lower()}.json")
    if os.path.isfile(ledger):
        with open(ledger, encoding="utf-8") as f:
            known = {w for entry in json.load(f).get("binaries", []) for w in entry.get("windows", [])}
    # Builds whose binary the symbol server does not have are not retried every month.
    missing_path = os.path.join(args.state, "missing", f"{module.lower()}.json")
    missing = {}
    if os.path.isfile(missing_path):
        with open(missing_path, encoding="utf-8") as f:
            missing = json.load(f)
    known |= set(missing)
    skipped = sum(1 for build, _, _ in events if build in known)
    events = [e for e in events if e[0] not in known]
    if skipped:
        print(f"{skipped} Windows builds already archived")
    if args.limit:
        events = events[: args.limit]
    distinct = len({sha for _, sha, _ in events})
    print(f"{args.name} ({args.arch}): {len(events)} Windows builds, {distinct} distinct binaries")
    if args.plan:
        for build, sha, info in events:
            print(f"  {build:<20} {sha[:12]}  {info.get('version', '')}")
        return 0

    stop = os.path.join(args.state, "STOPPED")
    if os.path.isfile(stop):
        print(f"refusing to run: {stop} says why the last run stopped; delete it once fixed", file=sys.stderr)
        return 3
    work = args.work or tempfile.mkdtemp(prefix="rewindows-history-")
    last_use = {sha: i for i, (_, sha, _) in enumerate(events)}
    timings = os.path.join(args.state, "timings", f"{module.lower()}.jsonl")
    os.makedirs(os.path.dirname(timings), exist_ok=True)
    failures = 0
    for i, (build, sha, info) in enumerate(events):
        folder = os.path.join(work, sha[:16])
        ir = os.path.join(folder, "ir.json")
        times = {"windows": build, "sha256": sha}
        try:
            if not os.path.isfile(ir):
                started = time.time()
                binary, pdb = acquire(args.name, info, folder)
                times["fetch"] = round(time.time() - started, 1)
                started = time.time()
                command = [windissect(), "extract", binary, "--out", ir]
                if pdb:
                    command += ["--pdb", pdb]
                result = subprocess.run(command, capture_output=True, text=True)
                if result.returncode != 0:
                    raise RuntimeError(f"extract failed: {(result.stderr or result.stdout).strip()[-300:]}")
                times["extract"] = round(time.time() - started, 1)
                times["pdb"] = bool(pdb)
                times["ir_mb"] = round(os.path.getsize(ir) / 1e6, 1)
            started = time.time()
            feed = [sys.executable, os.path.join(HERE, "rewindows_feed.py"), "publish", ir,
                    "--module", module, "--windows", build, "--state", args.state]
            if args.remote_root:
                feed += ["--remote-root", args.remote_root]
            if args.update:
                feed.append("--append")
            result = subprocess.run(feed, capture_output=True, text=True)
            sys.stdout.write(result.stdout)
            sys.stdout.flush()
            if result.returncode == 3:
                # The token expired or was revoked: every later build would fail the same way.
                stop = os.path.join(args.state, "STOPPED")
                with open(stop, "w", encoding="utf-8") as f:
                    f.write(f"{time.strftime('%Y-%m-%d %H:%M')} GitHub rejected the login at {module} {build}: "
                            f"{result.stderr.strip()[:300]}\n")
                print(f"STOPPED: GitHub rejected the login; see {stop}", flush=True)
                return 3
            if result.returncode != 0:
                raise RuntimeError((result.stderr or result.stdout).strip()[-300:])
            times["publish"] = round(time.time() - started, 1)
        except Unavailable as exc:  # Microsoft never published it: nothing to retry
            missing[build] = str(exc)
            os.makedirs(os.path.dirname(missing_path), exist_ok=True)
            with open(missing_path, "w", encoding="utf-8") as f:
                json.dump(missing, f, indent=2, sort_keys=True)
            times["missing"] = str(exc)
            print(f"  {module:<40} {build}  not on the symbol server", flush=True)
        except Exception as exc:  # one bad build must not stop the module's history
            failures += 1
            times["error"] = str(exc)[:300]
            print(f"  {module:<40} {build}  FAILED: {exc}", flush=True)
        with open(timings, "a", encoding="utf-8") as f:
            f.write(json.dumps(times) + "\n")
        if last_use[sha] == i:
            shutil.rmtree(folder, ignore_errors=True)
    if not args.work:
        shutil.rmtree(work, ignore_errors=True)
    print(f"{module}: {len(events) - failures}/{len(events)} builds fed")
    return 0 if failures == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
