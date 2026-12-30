"""Work through every module: stage its whole history, publish it, move on.

For each module, in priority order: `rewindows_history.py` stages every Windows build into
a local bare repo, `rewindows_feed.py push-staged` publishes it, and the staged files are
deleted. Two budgets bound the run:

- GitHub write requests per day (`--daily-budget`, counted here: one per release plus a
  few per module for pushes). A module whose releases would not fit waits for tomorrow.
- Releases are spaced (`--release-gap`, default 9 s, about 400 an hour) to stay under
  GitHub's 500-an-hour content limit.

New repos are budgeted separately by `rewindows_feed.py` (1000 a day).

Published modules are checked again every UPDATE_DAYS (25) days, before any new module:
the published repo is cloned as the staging repo, only Windows builds missing from the
ledger are fetched (`rewindows_history.py --update`), and they go on top as plain commits,
so the push is a fast-forward. Updates arrive in release order, so a Windows 10 update can
land after Windows 11 builds; each commit names its Windows build. `updated.json` records
when each module was last checked; builds the symbol server lacks are listed in
`missing/<module>.json` and not retried.

State, in `--state`: `done.json` (finished modules), `content-budget.json` (today's
count), `run.log`, `status.json` (what it is doing now). A `STOPPED` file, written when
GitHub rejects the token, stops the run until it is deleted.

Usage:
    python rewindows_run.py [--daily-budget 4800] [--only ntdll.dll,kernelbase.dll] [--dry-run]
"""

import argparse
import datetime
import json
import os
import re
import shutil
import subprocess
import sys
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import rewindows_history as history  # noqa: E402

FILENAMES = "https://winbindex.m417z.com/data/filenames.json"
CODE = re.compile(r"\.(dll|exe|sys|efi|ocx|cpl|drv|winmd)$", re.I)
# Well-known first, so the archive is useful long before it is complete.
PRIORITY = [
    "ntdll.dll", "kernelbase.dll", "kernel32.dll", "user32.dll", "gdi32.dll", "gdi32full.dll",
    "win32u.dll", "combase.dll", "ole32.dll", "oleaut32.dll", "rpcrt4.dll", "advapi32.dll",
    "sechost.dll", "ucrtbase.dll", "msvcrt.dll", "shell32.dll", "shlwapi.dll", "windows.storage.dll",
    "explorer.exe", "dwm.exe", "dwmcore.dll", "udwm.dll", "uxtheme.dll", "d3d11.dll", "d3d12.dll",
    "d3d12core.dll", "d2d1.dll", "dwrite.dll", "windowscodecs.dll", "dcomp.dll",
    "windows.ui.xaml.dll", "twinapi.appcore.dll", "twinui.dll", "twinui.pcshell.dll",
    "taskbar.dll", "startmenu.dll", "comctl32.dll", "comdlg32.dll", "winhttp.dll", "wininet.dll",
    "ws2_32.dll", "crypt32.dll", "bcrypt.dll", "ncrypt.dll", "secur32.dll", "sspicli.dll",
    "lsasrv.dll", "samsrv.dll", "services.exe", "svchost.exe", "winlogon.exe", "lsass.exe",
    "csrss.exe", "smss.exe", "wininit.exe", "conhost.exe", "cmd.exe", "powershell.exe",
    "msi.dll", "setupapi.dll", "cfgmgr32.dll", "dbghelp.dll", "dbgcore.dll",
]
# Kernel files wait for the syscall checks and the user's OK.
KERNEL = re.compile(r"(\.sys$|^ntoskrnl|^ntkrnl|^hal\.dll$|^ci\.dll$|^winload)", re.I)


def log(state, text):
    line = f"{datetime.datetime.now():%Y-%m-%d %H:%M:%S} {text}"
    print(line, flush=True)
    with open(os.path.join(state, "run.log"), "a", encoding="utf-8") as f:
        f.write(line + "\n")


def read_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (FileNotFoundError, ValueError):
        return default


def write_json(path, value):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(value, f, indent=2, sort_keys=True)
    os.replace(tmp, path)


def today():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")


def module_names(state):
    path = os.path.join(state, "filenames.json")
    if not os.path.isfile(path) or time.time() - os.path.getmtime(path) > 86400:
        request = urllib.request.Request(FILENAMES, headers={"User-Agent": "windissect-rewindows"})
        with urllib.request.urlopen(request, timeout=120) as response, open(path + ".part", "wb") as out:
            shutil.copyfileobj(response, out)
        os.replace(path + ".part", path)
    names = sorted({n.lower() for n in read_json(path, []) if CODE.search(n)})
    stems = {}
    for name in names:
        stems.setdefault(os.path.splitext(name)[0], []).append(name)
    ordered = [n for n in PRIORITY if n in names] + [n for n in names if n not in PRIORITY]
    return ordered, stems


def repo_name(name, stems):
    """The file's stem, unless another file shares it; then the full file name."""
    stem = os.path.splitext(name)[0]
    if len(stems.get(stem, [])) > 1 and not name.endswith(".dll"):
        return name
    return stem


BUDGET_REACHED = 10
# Windows ships updates monthly (second Tuesday, plus previews in between).
UPDATE_DAYS = 25


def archived_builds(state, module):
    """Windows builds already in the module's ledger, or known to be missing from Microsoft."""
    ledger = read_json(os.path.join(state, "ledger", f"{module.lower()}.json"), {})
    known = {w for entry in ledger.get("binaries", []) for w in entry.get("windows", [])}
    return known | set(read_json(os.path.join(state, "missing", f"{module.lower()}.json"), {}))


def until_tomorrow():
    now = datetime.datetime.now(datetime.timezone.utc)
    tomorrow = (now + datetime.timedelta(days=1)).replace(hour=0, minute=5, second=0, microsecond=0)
    return (tomorrow - now).total_seconds()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--state", default=os.path.join(os.path.expanduser("~"), ".rewindows"))
    ap.add_argument("--staging", default=os.path.join(os.path.expanduser("~"), "rewindows-staging"))
    ap.add_argument("--daily-budget", type=int, default=4800)
    ap.add_argument("--release-gap", type=float, default=9.0)
    ap.add_argument("--only", help="comma-separated file names")
    ap.add_argument("--dry-run", action="store_true", help="list what would run")
    ap.add_argument("--forever", action="store_true", help="when today's budget is used, wait for tomorrow")
    args = ap.parse_args()
    while True:
        code = run_once(args)
        if code != BUDGET_REACHED:
            return code
        if args.dry_run or not args.forever:
            return 0
        pause = until_tomorrow()
        log(args.state, f"sleeping {pause / 3600:.1f} h for tomorrow's budget")
        time.sleep(pause)


def run_once(args):
    os.makedirs(os.path.join(args.state, "winbindex"), exist_ok=True)
    os.makedirs(args.staging, exist_ok=True)

    names, stems = module_names(args.state)
    if args.only:
        wanted = [n.strip().lower() for n in args.only.split(",") if n.strip()]
        names = [n for n in wanted if n in set(names)]
    done = set(read_json(os.path.join(args.state, "done.json"), []))
    checked_path = os.path.join(args.state, "updated.json")
    checked = read_json(checked_path, {})
    budget_path = os.path.join(args.state, "content-budget.json")
    dry_used = 0

    def finish(name):
        """Mark `name` done and up to date; a dry run changes nothing."""
        if args.dry_run:
            return
        done.add(name)
        write_json(os.path.join(args.state, "done.json"), sorted(done))
        checked[name] = today()
        write_json(checked_path, checked)

    def due(name):
        """A published module is checked for new Windows builds every UPDATE_DAYS."""
        last = checked.get(name)
        if not last:
            return True
        age = datetime.date.fromisoformat(today()) - datetime.date.fromisoformat(last)
        return age.days >= UPDATE_DAYS

    # Published modules first: keeping the archive current matters more than growing it.
    updates = [n for n in names if n in done and due(n) and not KERNEL.search(n)]
    fresh = [n for n in names if n not in done and not KERNEL.search(n)]
    for name, update in [(n, True) for n in updates] + [(n, False) for n in fresh]:
        if os.path.isfile(os.path.join(args.state, "STOPPED")):
            log(args.state, "STOPPED file present; see it for why")
            return 3
        module = repo_name(name, stems)
        try:
            events = history.plan(name, "amd64", os.path.join(args.state, "winbindex"))
        except RuntimeError as exc:  # winbindex has no such file: nothing to archive
            log(args.state, f"{name}: {exc}; skipped")
            finish(name)
            continue
        except Exception as exc:  # network trouble: try again next run, do not mark it done
            log(args.state, f"{name}: could not plan ({exc}); left for the next run")
            continue
        known = archived_builds(args.state, module)
        events = [e for e in events if e[0] not in known]
        binaries = len({sha for _, sha, _ in events})
        if binaries == 0:
            finish(name)
            continue
        if update and not os.path.isfile(os.path.join(args.state, "ledger", f"{module.lower()}.json")):
            finish(name)  # marked done without anything published (winbindex had nothing then)
            continue
        budget = read_json(budget_path, {})
        if budget.get("day") != today():
            budget = {"day": today(), "used": 0}
        budget["used"] += dry_used
        need = binaries + 6
        if budget["used"] + need > args.daily_budget:
            log(args.state, f"daily budget reached ({budget['used']}/{args.daily_budget}); "
                            f"{name} ({binaries} binaries) waits for tomorrow")
            return BUDGET_REACHED
        verb = "update" if update else "new"
        if args.dry_run:
            print(f"{verb} {name} -> ReWindows/{module}: {len(events)} builds, {binaries} binaries", flush=True)
            dry_used += need
            continue

        write_json(os.path.join(args.state, "status.json"),
                   {"module": name, "repo": module, "binaries": binaries, "started": time.time(),
                    "update": update, "budget": budget})
        log(args.state, f"{name} -> ReWindows/{module} ({verb}): {len(events)} builds, {binaries} binaries")
        staged = os.path.join(args.staging, f"{module}.git")
        if update and not os.path.isdir(staged):
            # Stage on top of what is public, so the push is a plain fast-forward.
            seed = subprocess.run(["git", "clone", "-q", "--bare", f"https://github.com/ReWindows/{module}.git",
                                   staged], capture_output=True, text=True)
            if seed.returncode != 0:
                log(args.state, f"{name}: could not clone the published repo: {seed.stderr.strip()[-300:]}")
                shutil.rmtree(staged, ignore_errors=True)
                continue
        started = time.time()
        command = [sys.executable, "-u", os.path.join(HERE, "rewindows_history.py"), name,
                   "--remote-root", args.staging, "--state", args.state, "--module", module]
        if update:
            command.append("--update")
        stage = subprocess.run(command, capture_output=True, text=True)
        tail = (stage.stdout or "").strip().splitlines()[-1:] or ["(no output)"]
        log(args.state, f"{name}: staged in {time.time() - started:.0f}s: {tail[0]}")
        if stage.returncode == 3:
            return 3
        if not os.path.isdir(staged):
            log(args.state, f"{name}: nothing staged; skipped. {stage.stderr.strip()[-300:]}")
            finish(name)
            continue

        push = subprocess.run([sys.executable, "-u", os.path.join(HERE, "rewindows_feed.py"), "push-staged",
                               "--module", module, "--remote-root", args.staging,
                               "--staged-state", args.state, "--release-gap", str(args.release_gap),
                               "--state", args.state],
                              capture_output=True, text=True)
        made = re.search(r"(\d+) releases created", push.stdout or "")
        budget["used"] += (int(made.group(1)) if made else binaries) + 6
        write_json(budget_path, budget)
        if push.returncode == 3:
            log(args.state, f"{name}: GitHub rejected the login")
            with open(os.path.join(args.state, "STOPPED"), "w", encoding="utf-8") as f:
                f.write(push.stderr[-500:])
            return 3
        if push.returncode != 0:
            log(args.state, f"{name}: push failed: {(push.stderr or push.stdout).strip()[-300:]}")
            continue
        log(args.state, f"{name}: published ReWindows/{module} "
                        f"({made.group(1) if made else '?'} releases; budget {budget['used']}/{args.daily_budget})")
        shutil.rmtree(staged, ignore_errors=True)
        shutil.rmtree(os.path.join(args.staging, f"{module}.releases"), ignore_errors=True)
        finish(name)
    log(args.state, "every module done and up to date")
    return BUDGET_REACHED if args.forever else 0


if __name__ == "__main__":
    sys.exit(main())
