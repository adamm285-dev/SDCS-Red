#!/usr/bin/env python3
"""Baseline-Fail / Fix-Pass differential proof helper for SDCS_Red.

Proves that a newly added or modified regression test actually fails on the
unpatched base commit and passes on the current working tree, eliminating
tautological green tests (Bucket 2 / Verification Receipt "Broke it").

How it works:
1. Runs `--cmd` on the current working tree (must exit 0).
2. Identifies new/modified test files from git diff/untracked (or `--keep-tests`).
3. Checks out `--base` into a clean temporary `git worktree` (never mutates your repo).
4. Copies ONLY the selected test files into the temporary base worktree.
5. Runs `--cmd` in that unpatched base worktree (must exit non-zero, and optionally
   match `--expect-failure`).
6. Removes and prunes the temporary worktree and exits 0 (PROVEN), 1 (NOT PROVEN), or 2 (error).

Zero external dependencies: Python stdlib + git only.
"""

from __future__ import annotations

import argparse
import fnmatch
import glob
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "specs"})
_SECRET_ENV_SUBSTRINGS = ("KEY", "TOKEN", "SECRET", "PASS", "AUTH", "CRED", "COOKIE", "SESSION")


def _clean_subprocess_env() -> Dict[str, str]:
    """Scrub ambient API keys, tokens, and secrets before executing child processes."""
    env = {
        k: v
        for k, v in os.environ.items()
        if not any(tok in k.upper() for tok in _SECRET_ENV_SUBSTRINGS)
    }
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return env


def is_test_path(rel_path: str) -> bool:
    norm = rel_path.replace("\\", "/")
    parts = [p for p in norm.split("/") if p]
    if not parts:
        return False
    if any(p.lower() in _TEST_DIR_NAMES for p in parts[:-1]):
        return True
    name = parts[-1].lower()
    if name.startswith("test_"):
        return True
    stem, _, ext = name.rpartition(".")
    if not ext:
        return False
    return stem.endswith("_test") or stem.endswith(".test") or stem.endswith(".spec")


def run_git(repo: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", "-c", "core.quotePath=false", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=_clean_subprocess_env(),
        timeout=60,
    )


def run_check(cmd: str, cwd: str, timeout: int) -> Dict[str, Any]:
    env = _clean_subprocess_env()
    start = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            cwd=cwd,
            shell=True,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            env=env,
        )
        elapsed = round(time.monotonic() - start, 2)
        return {
            "returncode": proc.returncode,
            "timed_out": False,
            "elapsed_seconds": elapsed,
            "stdout": (proc.stdout or "")[-4000:],
            "stderr": (proc.stderr or "")[-4000:],
        }
    except subprocess.TimeoutExpired as exc:
        elapsed = round(time.monotonic() - start, 2)
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        return {
            "returncode": -1,
            "timed_out": True,
            "elapsed_seconds": elapsed,
            "stdout": out[-4000:],
            "stderr": err[-4000:],
        }


def _git_rel_to_repo_rel(git_rel: str, git_top: str, repo: str) -> Optional[str]:
    full = os.path.realpath(os.path.join(git_top, git_rel))
    repo_real = os.path.realpath(repo)
    try:
        if os.path.commonpath([repo_real, full]) != repo_real:
            return None
    except ValueError:
        return None
    rel = os.path.relpath(full, repo_real).replace("\\", "/")
    return None if rel.startswith("..") else rel


def _hash_file_chunked(digest: "hashlib._Hash", path: str) -> None:
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            digest.update(chunk)


def collect_changes(repo: str, base: str) -> Tuple[List[str], List[str], str, str, str]:
    top_proc = run_git(repo, "rev-parse", "--show-toplevel")
    if top_proc.returncode != 0:
        raise RuntimeError(top_proc.stderr.strip() or "git rev-parse --show-toplevel failed")
    git_top = os.path.realpath(top_proc.stdout.strip())
    repo_real = os.path.realpath(repo)
    sub_prefix = os.path.relpath(repo_real, git_top).replace("\\", "/")
    if sub_prefix == ".":
        sub_prefix = ""

    proc = run_git(repo, "diff", "--name-only", "--diff-filter=ACMRTUXB", base)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff against {base} failed")
    tracked: List[str] = []
    for line in proc.stdout.splitlines():
        line = line.strip().replace("\\", "/")
        if line:
            mapped = _git_rel_to_repo_rel(line, git_top, repo)
            if mapped is not None:
                tracked.append(mapped)

    untracked_proc = run_git(repo, "ls-files", "--others", "--exclude-standard")
    if untracked_proc.returncode != 0:
        raise RuntimeError(untracked_proc.stderr.strip() or "git ls-files failed")
    untracked: List[str] = []
    for line in untracked_proc.stdout.splitlines():
        line = line.strip().replace("\\", "/")
        if line:
            untracked.append(line)

    digest = hashlib.sha256()
    for rel in sorted(set(tracked) | set(untracked)):
        full = os.path.join(repo, rel)
        if os.path.isfile(full):
            digest.update(rel.encode("utf-8"))
            _hash_file_chunked(digest, full)
    return (
        sorted(set(tracked)),
        sorted(set(untracked)),
        digest.hexdigest()[:16],
        git_top,
        sub_prefix,
    )


def select_test_files(
    tracked: Sequence[str],
    untracked: Sequence[str],
    explicit: Sequence[str],
    repo: Optional[str] = None,
) -> List[str]:
    all_paths = sorted(set(tracked) | set(untracked))
    if not explicit:
        return [p for p in all_paths if is_test_path(p)]
    chosen: List[str] = []
    for rel in all_paths:
        norm = rel.replace("\\", "/")
        for pat in explicit:
            pnorm = pat.replace("\\", "/").rstrip("/")
            if norm == pnorm or norm.startswith(pnorm + "/") or fnmatch.fnmatch(norm, pnorm):
                chosen.append(rel)
                break
    # Also allow explicit --keep-tests paths/globs targeting existing unmodified test files on disk
    if repo is not None:
        repo_real = os.path.realpath(repo)
        for pat in explicit:
            pnorm = pat.replace("\\", "/").rstrip("/")
            if not pnorm:
                continue
            direct = os.path.realpath(os.path.join(repo_real, pnorm))
            try:
                within = os.path.commonpath([repo_real, direct]) == repo_real
            except ValueError:
                within = False
            if within and os.path.isfile(direct):
                chosen.append(os.path.relpath(direct, repo_real).replace("\\", "/"))
            else:
                for matched in glob.glob(os.path.join(repo_real, pnorm), recursive=True):
                    mreal = os.path.realpath(matched)
                    try:
                        mwithin = os.path.commonpath([repo_real, mreal]) == repo_real
                    except ValueError:
                        mwithin = False
                    if mwithin and os.path.isfile(mreal):
                        chosen.append(os.path.relpath(mreal, repo_real).replace("\\", "/"))
    return sorted(set(chosen))


def create_base_worktree(repo: str, base: str, dest: str) -> None:
    proc = run_git(repo, "worktree", "add", "--detach", dest, base)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"could not create git worktree at {base}")


def remove_base_worktree(repo: str, dest: str) -> None:
    res = run_git(repo, "worktree", "remove", "--force", dest)
    if os.path.exists(dest):
        shutil.rmtree(dest, ignore_errors=True)
    if res.returncode != 0 or not os.path.exists(dest):
        run_git(repo, "worktree", "prune")


def _write_json_report(json_out: str, payload: Dict[str, Any]) -> None:
    parent = os.path.dirname(os.path.abspath(json_out))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(json_out, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--cmd", required=True, help="test command to verify (must pass on current, fail on base)"
    )
    parser.add_argument("--repo", default=".", help="project root directory (default: .)")
    parser.add_argument("--base", default="HEAD", help="git base revision (default: HEAD)")
    parser.add_argument(
        "--keep-tests",
        nargs="*",
        default=[],
        help="explicit test paths or glob patterns to copy into the base tree",
    )
    parser.add_argument(
        "--expect-failure",
        help="substring that must appear in stdout/stderr of the base failure",
    )
    parser.add_argument(
        "--timeout", type=int, default=60, help="seconds per check run (default: 60, must be >= 1)"
    )
    parser.add_argument(
        "--json", dest="json_out", help="write structured proof report to JSON file"
    )
    return parser


def run_proof(
    repo: str,
    base: str,
    cmd: str,
    keep_tests: Sequence[str],
    expect_failure: Optional[str],
    timeout: int,
) -> Tuple[bool, Dict[str, Any]]:
    tracked, untracked, diff_sha, git_top, sub_prefix = collect_changes(repo, base)
    test_files = select_test_files(tracked, untracked, keep_tests, repo=repo)
    current = run_check(cmd, repo, timeout)
    info: Dict[str, Any] = {
        "base": base,
        "diff_sha256": diff_sha,
        "command": cmd,
        "changed_files": tracked,
        "untracked_files": untracked,
        "kept_test_files": test_files,
        "expected_failure": expect_failure,
        "current": current,
    }
    if current["returncode"] != 0:
        info["reason"] = f"check failed on current tree (exit {current['returncode']})"
        return False, info

    if not test_files:
        info["reason"] = "no new or modified test files detected in diff to prove against base"
        return False, info

    tmp_parent = tempfile.mkdtemp(prefix="prove-diff-base-")
    tmp = os.path.join(tmp_parent, "wt")
    try:
        create_base_worktree(git_top, base, tmp)
        wt_cwd = os.path.join(tmp, sub_prefix) if sub_prefix else tmp
        for rel in test_files:
            src = os.path.join(repo, rel)
            dst = os.path.join(wt_cwd, rel)
            if os.path.isfile(src):
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                shutil.copy2(src, dst)
        control = run_check(cmd, wt_cwd, timeout)
    finally:
        remove_base_worktree(git_top, tmp)
        shutil.rmtree(tmp_parent, ignore_errors=True)

    info["control"] = control
    if control["returncode"] == 0 and not control.get("timed_out"):
        info["reason"] = (
            "check passed on unpatched base; test is tautological (does not prove the fix)"
        )
        return False, info

    if expect_failure:
        diag = str(control.get("stdout", "")) + str(control.get("stderr", ""))
        if expect_failure not in diag:
            info["reason"] = f"base failed but expected diagnostic '{expect_failure}' was not found"
            return False, info

    return True, info


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.timeout < 1:
        print("prove_diff.py: error: --timeout must be >= 1", file=sys.stderr)
        return 2

    repo = os.path.abspath(args.repo)
    if not os.path.isdir(repo):
        print(f"prove_diff.py: error: not a directory: {repo}", file=sys.stderr)
        return 2

    rev = run_git(repo, "rev-parse", "--verify", args.base)
    if rev.returncode != 0:
        print(
            f"prove_diff.py: error: invalid git repo or base {args.base!r}: {rev.stderr.strip()}",
            file=sys.stderr,
        )
        return 2

    try:
        proven, info = run_proof(
            repo, args.base, args.cmd, args.keep_tests, args.expect_failure, args.timeout
        )
    except RuntimeError as exc:
        print(f"prove_diff.py: error: {exc}", file=sys.stderr)
        return 2

    verdict = "PROVEN" if proven else "NOT PROVEN"
    info["verdict"] = verdict

    if proven:
        print(f"PROVE: {verdict} (passed on current, failed on base as expected)")
        print(f"  Kept test files: {', '.join(info['kept_test_files'])}")
        print(
            f"  Base exit: {info['control']['returncode']} in {info['control']['elapsed_seconds']}s"
        )
    else:
        print(f"PROVE: {verdict}")
        print(f"  Reason: {info.get('reason')}")

    if args.json_out:
        _write_json_report(args.json_out, info)

    return 0 if proven else 1


if __name__ == "__main__":
    sys.exit(main())
