"""Add one Windows build of one module to the ReWindows archive.

One repo per module, one commit per distinct binary. A Windows build that ships the same
binary as the module's last one touches no repo at all: it is recorded in the local ledger,
and the ledger becomes the `ReWindows/index` repo, which maps every Windows build to the
binary each module shipped in it. Tagging every module for every Windows build would cost
about 15,000 pushes per build, 30 hours of GitHub's hourly limit, for builds where almost
nothing changed.

What goes where:
- A module repo holds `windissect rewindows split` output (`structure/`, `layout/`,
  `meta.json`), headers, Rust bindings, `index.json` and a README. Each binary is a commit
  tagged `bin-<key>`; `git diff bin-A bin-B -- structure headers` shows what changed.
  `build/` (the proof graph) is left out: it is new in every build, about 80% of each
  build's git delta on dxgi, and the release asset has it.
- The full IR, gzipped, is the asset of release `bin-<key>`, key = timestamp, PDB GUID, age.
- The ledger (`<state>/ledger/<module>.json`, `<state>/windows/<build>.json`) records which
  binary each module shipped in each Windows build.

GitHub limits content creation to 80 requests a minute and 500 an hour, and treats
excessive automated bulk activity as abuse. New repos are therefore budgeted per day
(`--new-repos-per-day`, 1000 by default) and spaced evenly; any secondary-limit response
pauses the feed before retrying.

Builds of one module must be fed oldest first: a commit goes on top of the repo's newest.

Usage:
    python rewindows_feed.py publish IR --module dxgi --windows 10.0.26100.9818 [--dry-run]
    python rewindows_feed.py publish IR --module dxgi --windows ... --remote-root D:/rw-staging
    python rewindows_feed.py budget

`--remote-root` stages everything in local bare repos (`<root>/<module>.git`, release assets
in `<root>/<module>.releases/`) instead of GitHub, to check a run before publishing it.
`--state` (default `~/.rewindows`) holds the ledger and the daily budget.
"""

import argparse
import datetime
import gzip
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time

ORG = "ReWindows"
ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
STATE_DIR = os.path.join(os.path.expanduser("~"), ".rewindows")
GITHUB_FILE_LIMIT = 100 * 1024 * 1024
# A release asset may be up to 2 GiB; stay well under it.
ASSET_LIMIT = 1900 * 1024 * 1024
BACKOFF_SECONDS = 15 * 60
MAX_RETRIES = 6
WINDOWS_BUILD = re.compile(r"^\d+\.\d+\.\d+(\.\d+)?$")
MODULE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
# The archive commits as the tool, not as a person: no account behind it.
AUTHOR = "Windissect"
EMAIL = "archive@windissect.invalid"


class Throttled(Exception):
    """GitHub answered with a secondary rate limit."""


class LoginRejected(Exception):
    """GitHub refused the token: expired, revoked or missing a permission. Retrying cannot help."""


# Exit code that tells rewindows_history.py to stop the whole run.
EXIT_LOGIN_REJECTED = 3


def windissect():
    exe = "windissect.exe" if os.name == "nt" else "windissect"
    built = os.path.join(ROOT, "target", "release", exe)
    return built if os.path.isfile(built) else exe


def run(args, cwd=None, check=True):
    result = subprocess.run(args, cwd=cwd, capture_output=True, text=True)
    text = (result.stderr or "") + (result.stdout or "")
    if result.returncode != 0 and re.search(
            r"Bad credentials|HTTP 401|Authentication failed|token .*expired|not logged in|"
            r"Resource not accessible by personal access token", text, re.I):
        raise LoginRejected(text.strip()[:300])
    if result.returncode != 0 and re.search(r"secondary rate limit|abuse|HTTP 429|HTTP 403", text, re.I):
        raise Throttled(text.strip()[:300])
    if check and result.returncode != 0:
        raise RuntimeError(f"{' '.join(args[:3])} failed: {text.strip()[:400]}")
    return result


def with_backoff(action, label):
    """Run `action`, pausing and retrying when GitHub throttles. Never retries other errors."""
    for attempt in range(1, MAX_RETRIES + 1):
        try:
            return action()
        except Throttled as exc:
            if attempt == MAX_RETRIES:
                raise RuntimeError(f"{label}: still throttled after {MAX_RETRIES} tries") from exc
            print(f"  {label}: throttled, pausing {BACKOFF_SECONDS // 60} min ({exc})", flush=True)
            time.sleep(BACKOFF_SECONDS)
    raise AssertionError("unreachable")


# --- the daily budget for new repos ---------------------------------------------------

def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def write_json(path, value):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8", newline="\n") as f:
        json.dump(value, f, indent=2, sort_keys=True)
        f.write("\n")
    os.replace(tmp, path)


def budget_path():
    return os.path.join(STATE_DIR, "budget.json")


def load_state():
    try:
        return read_json(budget_path(), {})
    except ValueError:
        return {}


def save_state(state):
    write_json(budget_path(), state)


# --- the ledger: which binary each module shipped in each Windows build ---------------

def ledger_path(module):
    return os.path.join(STATE_DIR, "ledger", f"{module.lower()}.json")


def load_ledger(module):
    return read_json(ledger_path(module), {"module": module, "binaries": []})


def record(module, windows, key, ledger):
    """Note that `windows` ships binary `key` of `module`, in both ledger views."""
    newest = ledger["binaries"][-1] if ledger["binaries"] else None
    if newest is None or newest["key"] != key:
        raise AssertionError("record() after the binary was added to the ledger")
    newest["windows"].append(windows)
    write_json(ledger_path(module), ledger)
    build_path = os.path.join(STATE_DIR, "windows", f"{windows}.json")
    build = read_json(build_path, {"windows": windows, "modules": {}})
    build["modules"][module] = key
    write_json(build_path, build)


def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def wait_for_new_repo_slot(per_day):
    """Block until creating one more repo stays inside today's budget and spacing."""
    if per_day <= 0:
        raise RuntimeError("--new-repos-per-day must be positive")
    spacing = 86400.0 / per_day
    while True:
        state = load_state()
        if state.get("day") != today():
            state = {"day": today(), "created": 0, "last": state.get("last", 0)}
            save_state(state)
        if state["created"] >= per_day:
            tomorrow = datetime.datetime.now(datetime.timezone.utc).replace(
                hour=0, minute=0, second=5, microsecond=0) + datetime.timedelta(days=1)
            pause = (tomorrow - datetime.datetime.now(datetime.timezone.utc)).total_seconds()
            print(f"  daily budget of {per_day} new repos used; resuming in {pause / 3600:.1f} h", flush=True)
            time.sleep(max(pause, 60))
            continue
        gap = state.get("last", 0) + spacing - time.time()
        if gap > 0:
            time.sleep(gap)
        return


def spend_new_repo_slot():
    state = load_state()
    if state.get("day") != today():
        state = {"day": today(), "created": 0}
    state["created"] = state.get("created", 0) + 1
    state["last"] = time.time()
    save_state(state)


# --- one build ------------------------------------------------------------------------

def binary_key(ir):
    """Timestamp, PDB GUID and age: what names one exact binary."""
    binary = ir.get("binary", {})
    stamp = str(binary.get("timestamp") or "notimestamp")
    guid = str(binary.get("pdb_guid") or "nopdb")
    age = binary.get("pdb_age")
    key = f"{stamp}-{guid}" + (f"-{age}" if age is not None else "")
    return re.sub(r"[^A-Za-z0-9._-]", "_", key)


def repo_exists(repo):
    result = run(["gh", "repo", "view", repo, "--json", "name"], check=False)
    return result.returncode == 0


def clone_or_init(url, workdir, exists):
    if exists:
        with_backoff(lambda: run(["git", "clone", "-q", url, workdir]), "clone")
        run(["git", "fetch", "-q", "--tags"], cwd=workdir)
    else:
        os.makedirs(workdir, exist_ok=True)
        run(["git", "init", "-q", "-b", "main"], cwd=workdir)
    run(["git", "config", "user.name", AUTHOR], cwd=workdir)
    run(["git", "config", "user.email", EMAIL], cwd=workdir)


def load_index(workdir, module):
    path = os.path.join(workdir, "index.json")
    if os.path.isfile(path):
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    return {"module": module, "format": 2, "binaries": []}


def retire_old_layout(workdir):
    """Drop the first archive's `history/` tree; git keeps it for anyone who wants it.

    Those repos hold one gzipped IR each from before analysis revisions were recorded, and
    were force-pushed, so there is no history to keep in step with.
    """
    old = os.path.join(workdir, "history")
    if os.path.isdir(old) and not os.path.isfile(os.path.join(workdir, "index.json")):
        shutil.rmtree(old)


def regenerate(workdir, ir_path):
    """Replace the split IR, headers and Rust bindings in `workdir` with this build's."""
    run([windissect(), "rewindows", "split", ir_path, "--out", workdir])
    shutil.rmtree(os.path.join(workdir, "build"), ignore_errors=True)
    for kind, command in (("headers", "emit-headers"), ("rust", "emit-rust")):
        target = os.path.join(workdir, kind)
        if os.path.isdir(target):
            shutil.rmtree(target)
        run([windissect(), command, "--ir", ir_path, "--out", target])


def write_readme(workdir, module, index):
    binaries = index["binaries"]
    lines = [
        f"# {module}",
        "",
        f"What `{module}` looks like in every Windows build since Windows 10: its classes,",
        "functions, types and vtables, recovered by [Windissect](https://github.com/razecrs/windissect).",
        "",
        f"{len(binaries)} distinct binaries so far. Each is one commit, tagged `bin-<key>`.",
        "`windows.json` lists every Windows build and the binary it shipped.",
        "",
        "Commits follow build numbers, not release dates. Windows 10 kept getting updates after",
        "Windows 11 began, so a 2025 Windows 10 binary can sit before a 2021 Windows 11 one, and",
        "neighbouring commits can be different Windows versions: compare two specific binaries",
        "rather than reading a big diff between neighbours as one update.",
        "",
        "Unofficial: not affiliated with or endorsed by Microsoft. This is analysis output only;",
        "no Microsoft binaries or PDBs are stored here.",
        "",
        "## Read it",
        "",
        "- `headers/`: recovered C++ class headers.",
        "- `rust/`: generated Rust bindings.",
        "- `structure/`: everything Windissect knows, without addresses, one record per line.",
        "  This is the part to diff.",
        "- `layout/`: the addresses, by record.",
        "",
        "## Compare two binaries",
        "",
        "```sh",
        "git diff bin-<old key> bin-<new key> -- structure headers",
        "```",
        "",
        "The full IR of each binary, with the evidence behind every claim, is attached to the",
        "release of the same name. Without it, rebuild everything but the evidence from the repo:",
        "",
        "```sh",
        "windissect rewindows join . --without-build --out ir.json",
        "windissect diff old.json ir.json --markdown-out changes.md",
        "```",
        "",
        "Binaries and PDBs come from Microsoft's symbol server, found through",
        "[Winbindex](https://winbindex.m417z.com) by m417z.",
        "",
        "## Binaries",
        "",
        "| binary | first shipped in | analysis |",
        "| --- | --- | ---: |",
    ]
    for entry in binaries:
        lines.append(f"| `{entry['key']}` | Windows {entry.get('first_windows', '?')} | {entry.get('analysis', 0)} |")
    lines.append("")
    with open(os.path.join(workdir, "README.md"), "w", encoding="utf-8", newline="\n") as f:
        f.write("\n".join(lines))


def save_index(workdir, index):
    with open(os.path.join(workdir, "index.json"), "w", encoding="utf-8", newline="\n") as f:
        json.dump(index, f, indent=2, sort_keys=True)
        f.write("\n")


def publish(ir_path, module, windows, per_day, dry_run, remote_root=None, append=False):
    """Add `windows` to `module`. `append` lets a build older than ones already fed go on
    top: a monthly update for Windows 10 arrives after Windows 11 builds are archived."""
    if not WINDOWS_BUILD.match(windows):
        raise RuntimeError(f"{windows!r} is not a Windows build number")
    if not MODULE_NAME.match(module):
        raise RuntimeError(f"{module!r} is not a usable repo name")
    with open(ir_path, encoding="utf-8") as f:
        ir = json.load(f)
    # Small binaries make small records (winver: 58 KB), so judge by content, not size.
    if not ir.get("symbols") and not ir.get("functions"):
        raise RuntimeError(f"{ir_path} has no symbols and no functions: an empty record, not archived")
    key = binary_key(ir)
    analysis = int(ir.get("analysis", 0))

    ledger = load_ledger(module)
    shipped = [w for entry in ledger["binaries"] for w in entry["windows"]]
    if windows in shipped:
        print(f"  {module:<40} {windows} already archived")
        return
    if not append and shipped and windows_tuple(windows) < max(windows_tuple(w) for w in shipped):
        raise RuntimeError(f"{windows} is older than builds already fed; feed builds oldest first")
    newest = ledger["binaries"][-1] if ledger["binaries"] else None
    if newest and newest["key"] == key:
        # The same binary as last time: nothing to push, only a ledger line.
        if not dry_run:
            record(module, windows, key, ledger)
        print(f"  {module:<40} {windows}  same binary", flush=True)
        return
    if newest and newest.get("analysis", 0) != analysis:
        raise RuntimeError(
            f"the module's newest binary is from analysis revision {newest.get('analysis', 0)}, this IR "
            f"from {analysis}; re-run the module's older builds first")

    tag = f"bin-{key}"
    repo = f"{ORG}/{module}"
    if remote_root:
        url = os.path.abspath(os.path.join(remote_root, f"{module}.git"))
        exists = os.path.isdir(url)
    else:
        url = f"https://github.com/{repo}.git"
        exists = repo_exists(repo)
    work = tempfile.mkdtemp(prefix="rewindows-")
    workdir = os.path.join(work, module)
    keep = False
    try:
        clone_or_init(url, workdir, exists)
        index = load_index(workdir, module)
        retire_old_layout(workdir)
        if any(entry["key"] == key for entry in index["binaries"]):
            # Pushed before the ledger was written (an interrupted run, or another machine).
            print(f"  {module:<40} {windows}  binary {key} already in the repo")
        else:
            regenerate(workdir, ir_path)
            index["binaries"].append({"key": key, "analysis": analysis, "first_windows": windows,
                                      "sha256": ir.get("binary", {}).get("sha256")})
            save_index(workdir, index)
            write_readme(workdir, module, index)
            run(["git", "add", "-A"], cwd=workdir)
            body = f"Binary {key}, analysis revision {analysis}.\n\nGenerated-by: windissect\n"
            run(["git", "commit", "-q", "-m", f"{module} in Windows {windows}\n\n{body}"], cwd=workdir)
            run(["git", "tag", tag], cwd=workdir)
            print(f"  {module:<40} {windows}  new binary {key}", flush=True)
            if dry_run:
                print(f"  dry run: left the result in {workdir}")
                keep = True
                return
            push(module, repo, url, workdir, exists, tag, key, ir_path, work, per_day, remote_root)

        ledger["binaries"].append({"key": key, "analysis": analysis, "windows": []})
        record(module, windows, key, ledger)
    finally:
        if not keep:
            shutil.rmtree(work, ignore_errors=True)


def push(module, repo, url, workdir, exists, tag, key, ir_path, work, per_day, remote_root):
    if remote_root:
        if not exists:
            run(["git", "init", "-q", "--bare", "-b", "main", url])
            run(["git", "remote", "add", "origin", url], cwd=workdir)
        run(["git", "push", "-q", "origin", "main", tag], cwd=workdir)
        assets = os.path.join(remote_root, f"{module}.releases")
        os.makedirs(assets, exist_ok=True)
        pack_ir(ir_path, os.path.join(assets, f"{key}.ir.json.gz"))
        return
    if not exists:
        wait_for_new_repo_slot(per_day)
        with_backoff(lambda: run(["gh", "repo", "create", repo, "--public", "--description",
                                  f"{module} in every Windows build, recovered by Windissect"]), "create")
        spend_new_repo_slot()
        run(["git", "remote", "add", "origin", f"https://github.com/{repo}.git"], cwd=workdir)
    # Never force: the history is the archive.
    with_backoff(lambda: run(["git", "push", "-q", "origin", "main", tag], cwd=workdir), "push")
    upload_ir(repo, key, ir_path, work)


def upload_ir(repo, key, ir_path, work):
    packed = os.path.join(work, f"{key}.ir.json.gz")
    pack_ir(ir_path, packed)
    release = f"bin-{key}"
    # The tag is already pushed, so the release attaches to that exact commit.
    with_backoff(lambda: run(["gh", "release", "create", release, packed, "-R", repo,
                              "--title", f"Binary {key}", "--notes", "Full Windissect IR, gzipped.",
                              "--verify-tag"]), "release")


def pack_ir(ir_path, packed):
    with open(ir_path, "rb") as fin, gzip.open(packed, "wb", compresslevel=9) as fout:
        shutil.copyfileobj(fin, fout, length=8 * 1024 * 1024)
    if os.path.getsize(packed) > ASSET_LIMIT:
        raise RuntimeError(f"{packed}: gzipped IR is over the release asset limit")


def windows_tuple(build):
    return tuple(int(part) for part in build.split("."))


# Builds that share one servicing branch (19041-19045 are one codebase with feature flags),
# so their updates ship the same binaries and belong in one line.
LINES = {
    10240: "10-1507", 10586: "10-1511", 14393: "10-1607", 15063: "10-1703", 16299: "10-1709",
    17134: "10-1803", 17763: "10-1809", 18362: "10-1903", 18363: "10-1903",
    19041: "10-2004", 19042: "10-2004", 19043: "10-2004", 19044: "10-2004", 19045: "10-2004",
    22000: "11-21H2", 22621: "11-22H2", 22631: "11-22H2", 26100: "11-24H2", 26200: "11-24H2",
    28000: "11-26H1",
}


def release_line(build):
    number = windows_tuple(build)[2]
    return f"windows-{LINES.get(number, str(number))}"


def build_line_branches(workdir, module, windows):
    """One branch per Windows release line, in build order, so neighbouring commits are
    one month's update of that line. `main` holds every binary in the order it was
    archived, which mixes lines once monthly updates arrive.

    Each line commit reuses the tree of the binary's tagged commit and that commit's dates,
    so the branches add no content and rebuild to the same hashes; one only changes when a
    build is inserted mid-line (a binary the symbol server served late). Returns the
    branch names."""
    lines = {}
    for build, key in windows:
        keys = lines.setdefault(release_line(build), [])
        if not keys or keys[-1][1] != key:
            keys.append((build, key))
    names = []
    for line, keys in sorted(lines.items()):
        parent = None
        for build, key in keys:
            tag = f"bin-{key}"
            found = run(["git", "rev-parse", "-q", "--verify", f"{tag}^{{tree}}"], cwd=workdir, check=False)
            if found.returncode != 0:
                continue
            author, committer = run(["git", "log", "-1", "--format=%aI%n%cI", tag],
                                    cwd=workdir).stdout.split()
            env = dict(os.environ, GIT_AUTHOR_NAME=AUTHOR, GIT_AUTHOR_EMAIL=EMAIL, GIT_AUTHOR_DATE=author,
                       GIT_COMMITTER_NAME=AUTHOR, GIT_COMMITTER_EMAIL=EMAIL, GIT_COMMITTER_DATE=committer)
            command = ["git", "commit-tree", found.stdout.strip(), "-m",
                       f"{module} in Windows {build}\n\nSame files as tag {tag}; {line} only.\n"]
            if parent:
                command[3:3] = ["-p", parent]
            parent = subprocess.run(command, cwd=workdir, env=env, capture_output=True, text=True,
                                    check=True).stdout.strip()
        if parent:
            run(["git", "update-ref", f"refs/heads/{line}", parent], cwd=workdir)
            names.append(line)
    return names


def push_staged(module, remote_root, staged_state, per_day, release_gap):
    """Publish a module staged with --remote-root: its history, tags and release assets.

    A repo in the first archive's layout (one force-pushed commit, no index.json) keeps that
    commit on a `legacy` branch before `main` is replaced; nothing already public is lost.
    """
    bare = os.path.abspath(os.path.join(remote_root, f"{module}.git"))
    assets = os.path.join(remote_root, f"{module}.releases")
    if not os.path.isdir(bare):
        raise RuntimeError(f"nothing staged for {module} in {remote_root}")
    repo = f"{ORG}/{module}"
    url = f"https://github.com/{repo}.git"
    work = tempfile.mkdtemp(prefix="rewindows-push-")
    workdir = os.path.join(work, module)
    try:
        run(["git", "clone", "-q", bare, workdir])
        run(["git", "fetch", "-q", "--tags"], cwd=workdir)
        run(["git", "config", "user.name", AUTHOR], cwd=workdir)
        run(["git", "config", "user.email", EMAIL], cwd=workdir)
        staged_head = run(["git", "rev-parse", "HEAD"], cwd=workdir).stdout.strip()
        run(["git", "remote", "add", "github", url], cwd=workdir)
        force = False
        if repo_exists(repo):
            with_backoff(lambda: run(["git", "fetch", "-q", "github", "main"], cwd=workdir), "fetch")
            listing = run(["git", "ls-tree", "--name-only", "FETCH_HEAD"], cwd=workdir).stdout.split()
            if "index.json" not in listing:
                with_backoff(lambda: run(["git", "push", "-q", "github", "FETCH_HEAD:refs/heads/legacy"],
                                         cwd=workdir), "legacy")
                print(f"  {module}: kept the first archive's commit on branch legacy", flush=True)
                force = True
            elif run(["git", "merge-base", "--is-ancestor", staged_head, "FETCH_HEAD"], cwd=workdir,
                     check=False).returncode == 0:
                # GitHub already has the staged history plus earlier list commits: build on it.
                run(["git", "reset", "-q", "--hard", "FETCH_HEAD"], cwd=workdir)
            elif run(["git", "merge-base", "--is-ancestor", "FETCH_HEAD", staged_head], cwd=workdir,
                     check=False).returncode != 0:
                raise RuntimeError("GitHub's main and the staged history have diverged; refusing to overwrite")
            created = False
        else:
            created = True
        index = load_index(workdir, module)
        # Which Windows builds shipped which binary, from the staged ledger.
        global STATE_DIR
        saved, STATE_DIR = STATE_DIR, os.path.abspath(staged_state)
        ledger = load_ledger(module)
        STATE_DIR = saved
        # A binary can come back (A, B, then A again), so one key may have several entries.
        shipped = {}
        for entry in ledger["binaries"]:
            shipped.setdefault(entry["key"], []).extend(entry["windows"])
        windows = sorted(((w, key) for key, builds in shipped.items() for w in builds),
                         key=lambda item: windows_tuple(item[0]))
        with open(os.path.join(workdir, "windows.json"), "w", encoding="utf-8", newline="\n") as f:
            json.dump({"module": module, "windows": {w: key for w, key in windows}}, f, indent=2)
            f.write("\n")
        write_readme(workdir, module, index)
        run(["git", "add", "-A"], cwd=workdir)
        if run(["git", "diff", "--cached", "--quiet"], cwd=workdir, check=False).returncode != 0:
            run(["git", "commit", "-q", "-m", f"List the Windows builds that shipped each {module}\n\n"
                 "Generated-by: windissect\n"], cwd=workdir)

        if created:
            wait_for_new_repo_slot(per_day)
            with_backoff(lambda: run(["gh", "repo", "create", repo, "--public", "--description",
                                      f"{module} in every Windows build, recovered by Windissect"]), "create")
            spend_new_repo_slot()
            force = False
        push = ["git", "push", "-q", "github", "HEAD:refs/heads/main"]
        if force:
            push.insert(3, "--force")
        with_backoff(lambda: run(push, cwd=workdir), "push main")
        with_backoff(lambda: run(["git", "push", "-q", "github", "--tags"], cwd=workdir), "push tags")
        print(f"  {module}: pushed {len(index['binaries'])} binaries", flush=True)
        lines = build_line_branches(workdir, module, windows)
        if lines:
            # Derived views of main, rebuilt each time: force only rewrites a line that changed.
            with_backoff(lambda: run(["git", "push", "-q", "--force", "github"]
                                     + [f"refs/heads/{name}:refs/heads/{name}" for name in lines],
                                     cwd=workdir), "push lines")
            print(f"  {module}: {len(lines)} release-line branches", flush=True)

        existing = set(run(["gh", "release", "list", "-R", repo, "--limit", "1000", "--json", "tagName",
                            "--jq", ".[].tagName"]).stdout.split())
        made = 0
        for entry in index["binaries"]:
            tag = f"bin-{entry['key']}"
            if tag in existing:
                continue
            packed = os.path.join(assets, f"{entry['key']}.ir.json.gz")
            if not os.path.isfile(packed):
                print(f"  {module}: no staged IR for {tag}; release skipped", flush=True)
                continue
            with_backoff(lambda: run(["gh", "release", "create", tag, packed, "-R", repo,
                                      "--title", f"Binary {entry['key']}",
                                      "--notes", f"Full Windissect IR, gzipped. First shipped in Windows "
                                                 f"{entry.get('first_windows', '?')}.",
                                      "--verify-tag"]), f"release {tag}")
            made += 1
            # Releases are content creation; pace them well under 80 a minute.
            time.sleep(release_gap)
        print(f"  {module}: {made} releases created", flush=True)
    finally:
        shutil.rmtree(work, ignore_errors=True)


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="command", required=True)
    p = sub.add_parser("publish", help="add one Windows build of one module")
    p.add_argument("ir")
    p.add_argument("--module", required=True)
    p.add_argument("--windows", required=True, help="Windows build, e.g. 10.0.26100.9818")
    p.add_argument("--new-repos-per-day", type=int, default=1000)
    p.add_argument("--dry-run", action="store_true", help="build the commit locally, push nothing")
    p.add_argument("--remote-root", help="stage in local bare repos under this folder, not GitHub")
    p.add_argument("--state", help="ledger and budget folder (default ~/.rewindows)")
    p.add_argument("--append", action="store_true",
                   help="allow a build older than ones already fed (monthly updates)")
    b = sub.add_parser("budget", help="show today's new-repo count")
    b.add_argument("--state", help="ledger and budget folder (default ~/.rewindows)")
    s = sub.add_parser("push-staged", help="publish a module staged with --remote-root")
    s.add_argument("--module", required=True)
    s.add_argument("--remote-root", required=True)
    s.add_argument("--staged-state", required=True, help="the --state the staging run used")
    s.add_argument("--new-repos-per-day", type=int, default=1000)
    s.add_argument("--release-gap", type=float, default=5.0, help="seconds between releases")
    s.add_argument("--state", help="ledger and budget folder (default ~/.rewindows)")
    args = ap.parse_args()
    if args.state:
        global STATE_DIR
        STATE_DIR = os.path.abspath(args.state)

    if args.command == "push-staged":
        try:
            push_staged(args.module, args.remote_root, args.staged_state, args.new_repos_per_day,
                        args.release_gap)
        except LoginRejected as exc:
            print(f"GitHub rejected the login; renew the token (rewindows-token.ps1). {exc}", file=sys.stderr)
            return EXIT_LOGIN_REJECTED
        except RuntimeError as exc:
            print(f"  {args.module}: FAILED: {exc}", file=sys.stderr)
            return 1
        return 0
    if args.command == "budget":
        state = load_state()
        print(json.dumps(state if state.get("day") == today() else {"day": today(), "created": 0}))
        return 0
    try:
        publish(args.ir, args.module, args.windows, args.new_repos_per_day, args.dry_run, args.remote_root,
                args.append)
    except LoginRejected as exc:
        print(f"GitHub rejected the login; renew the token (rewindows-token.ps1). {exc}", file=sys.stderr)
        return EXIT_LOGIN_REJECTED
    except RuntimeError as exc:
        print(f"  {args.module:<40} FAILED: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
