#!/usr/bin/env python3
"""Diff-scoped AST mutation testing for SDCS_Red (Meta ACH verification).

Mutates only changed source lines (from `git diff` or explicit `--files`) inside
an isolated temporary copy of the project, runs the test command on each mutant,
and reports every mutant that survived (the test command still exited 0).

Designed for Bucket 6 (Meta ACH Mutation Check) in SDCS_Red:
- Automates the 2 to 3 Meta ACH mutations in tempfile.TemporaryDirectory() sandboxes.
- Zero external dependencies: Python stdlib only.
- Strict Windows PowerShell safety (UTF-8 subprocesses, secret scrubbing, sandbox containment).
- Exit codes: 0 no surviving mutants (all killed), 1 surviving mutant(s) found, 2 usage/error.
"""

from __future__ import annotations

import argparse
import ast
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from typing import Any, Dict, List, Optional, Sequence, Tuple

_TEST_DIR_NAMES = frozenset({"tests", "test", "__tests__", "spec", "specs"})
TEXT_MUTATE_EXTS = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".go", ".rs", ".zig")
SUPPORTED_EXTS = (".py",) + TEXT_MUTATE_EXTS
SKIP_LINE_PREFIXES = ("//", "/*", "*", "import ", "export type ", "package ", "use ")
_SECRET_ENV_SUBSTRINGS = ("KEY", "TOKEN", "SECRET", "PASS", "AUTH", "CRED", "COOKIE", "SESSION")
_HUNK_FULL_RE = re.compile(r"^@@ -(\d+)(?:,(\d+))? \+(\d+)(?:,(\d+))? @@")

LEXICAL_RULES: List[Tuple[str, re.Pattern[str], str]] = [
    ("=== -> !==", re.compile(r"==="), "!=="),
    ("!== -> ===", re.compile(r"!=="), "==="),
    ("== -> !=", re.compile(r"(?<![=!<>])==(?!=)"), "!="),
    ("!= -> ==", re.compile(r"(?<![=!<>])!=(?!=)"), "=="),
    ("<= -> <", re.compile(r"<="), "<"),
    (">= -> >", re.compile(r">="), ">"),
    ("< -> <=", re.compile(r"(?<![<-])<(?![=<])"), "<="),
    ("> -> >=", re.compile(r"(?<![=>-])>(?![=>])"), ">="),
    ("&& -> ||", re.compile(r"&&"), "||"),
    ("|| -> &&", re.compile(r"\|\|"), "&&"),
    ("true -> false", re.compile(r"\btrue\b"), "false"),
    ("false -> true", re.compile(r"\bfalse\b"), "true"),
    ("+ -> -", re.compile(r"(?<=\s)\+(?=\s)"), "-"),
    ("- -> +", re.compile(r"(?<=\s)-(?=\s)"), "+"),
]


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


def _count_lines_streaming(path: str) -> int:
    with open(path, "rb") as handle:
        count = 0
        last_byte = b""
        while True:
            chunk = handle.read(65536)
            if not chunk:
                break
            count += chunk.count(b"\n")
            last_byte = chunk[-1:]
        if last_byte and last_byte != b"\n":
            count += 1
        return max(1, count)


def changed_source_lines(
    repo: str, base: str, include_tests: bool, include_untracked: bool
) -> Dict[str, List[int]]:
    top_proc = run_git(repo, "rev-parse", "--show-toplevel")
    git_top = (
        os.path.realpath(top_proc.stdout.strip())
        if top_proc.returncode == 0
        else os.path.realpath(repo)
    )

    proc = run_git(repo, "-c", "diff.noprefix=false", "diff", "--unified=0", base)
    if proc.returncode != 0:
        raise RuntimeError(proc.stderr.strip() or f"git diff against {base} failed")
    targets: Dict[str, List[int]] = {}
    current: Optional[str] = None
    old_rem = 0
    new_rem = 0
    for line in proc.stdout.splitlines():
        if old_rem > 0 or new_rem > 0:
            if line.startswith("+"):
                new_rem = max(0, new_rem - 1)
                continue
            if line.startswith("-"):
                old_rem = max(0, old_rem - 1)
                continue
            if line.startswith(" "):
                old_rem = max(0, old_rem - 1)
                new_rem = max(0, new_rem - 1)
                continue
            if line.startswith("\\"):
                continue
            old_rem = 0
            new_rem = 0

        if line.startswith("+++ b/"):
            git_rel = line[6:].strip().replace("\\", "/")
            rel = _git_rel_to_repo_rel(git_rel, git_top, repo)
            if rel and rel.endswith(SUPPORTED_EXTS) and (include_tests or not is_test_path(rel)):
                current = rel
                targets.setdefault(current, [])
            else:
                current = None
        elif line.startswith("+++ /dev/null"):
            current = None
        elif line.startswith("@@ ") and current:
            m = _HUNK_FULL_RE.match(line)
            if m:
                old_rem = int(m.group(2)) if m.group(2) is not None else 1
                start = int(m.group(3))
                count = int(m.group(4)) if m.group(4) is not None else 1
                new_rem = count
                if count > 0:
                    targets[current].extend(range(start, start + count))
    if include_untracked:
        untracked = run_git(repo, "ls-files", "--others", "--exclude-standard")
        if untracked.returncode == 0:
            for raw_rel in untracked.stdout.splitlines():
                rel = raw_rel.strip().replace("\\", "/")
                if rel.endswith(SUPPORTED_EXTS) and (include_tests or not is_test_path(rel)):
                    full = os.path.join(repo, rel)
                    if os.path.isfile(full):
                        count = _count_lines_streaming(full)
                        targets[rel] = list(range(1, count + 1))
    return {k: sorted(set(v)) for k, v in targets.items() if v}


def line_offsets(source: str) -> List[int]:
    offsets = [0]
    for line in source.splitlines(keepends=True):
        offsets.append(offsets[-1] + len(line))
    return offsets


def _utf8_byte_col_to_char_col(line_str: str, byte_col: int) -> int:
    raw = line_str.encode("utf-8")
    clamped = max(0, min(byte_col, len(raw)))
    return len(raw[:clamped].decode("utf-8", errors="ignore"))


def span_to_indices(
    lines: List[str], offsets: List[int], node: ast.AST
) -> Optional[Tuple[int, int]]:
    lineno = getattr(node, "lineno", None)
    col = getattr(node, "col_offset", None)
    end_lineno = getattr(node, "end_lineno", None)
    end_col = getattr(node, "end_col_offset", None)
    if None in (lineno, col, end_lineno, end_col):
        return None
    if lineno < 1 or end_lineno > len(lines):
        return None
    start_char = _utf8_byte_col_to_char_col(lines[lineno - 1], int(col))
    end_char = _utf8_byte_col_to_char_col(lines[end_lineno - 1], int(end_col))
    start = offsets[lineno - 1] + start_char
    end = offsets[end_lineno - 1] + end_char
    return (start, end) if 0 <= start < end else None


def mask_strings_and_comments(line: str, *, is_rust: bool = False) -> str:
    chars = list(line)
    i = 0
    n = len(chars)
    while i < n:
        ch = chars[i]
        if ch == "/" and i + 1 < n and chars[i + 1] == "/":
            for j in range(i, n):
                if chars[j] != "\n":
                    chars[j] = " "
            break
        if ch == "/" and i + 1 < n and chars[i + 1] == "*":
            end_idx = line.find("*/", i + 2)
            stop = (end_idx + 2) if end_idx != -1 else n
            for j in range(i, stop):
                if chars[j] != "\n":
                    chars[j] = " "
            i = stop
            continue
        if ch in ('"', "'", "`"):
            # In Rust, lifetime annotations like `'a` or `'static` are not char literals.
            if is_rust and ch == "'":
                # Check if this is a char literal ('x' or '\n'); otherwise treat as lifetime.
                is_char_lit = (i + 2 < n and chars[i + 1] != "\\" and chars[i + 2] == "'") or (
                    i + 3 < n and chars[i + 1] == "\\" and chars[i + 3] == "'"
                )
                if not is_char_lit:
                    # Mask lifetime identifier (`'a` / `'static`) plus surrounding angle tokens if generic? No, just leave `'` unquoted so it doesn't swallow code!
                    chars[i] = " "
                    j = i + 1
                    while j < n and (chars[j].isalnum() or chars[j] == "_"):
                        chars[j] = " "
                        j += 1
                    # Also mask immediately preceding `<` if part of `<'a>` generic parameter list
                    if i > 0 and chars[i - 1] == "<":
                        chars[i - 1] = " "
                    if j < n and chars[j] == ">":
                        chars[j] = " "
                    i = j
                    continue
            quote = ch
            chars[i] = " "
            i += 1
            while i < n:
                if chars[i] == "\\" and i + 1 < n:
                    chars[i] = " "
                    chars[i + 1] = " "
                    i += 2
                    continue
                cur = chars[i]
                if cur != "\n":
                    chars[i] = " "
                i += 1
                if cur == quote:
                    break
            continue
        i += 1
    return "".join(chars)


def generate_lexical_mutants(
    source: str, rel_path: str, target_lines: Optional[Sequence[int]]
) -> List[Dict[str, Any]]:
    allowed = set(target_lines) if target_lines is not None else None
    lines = source.splitlines(keepends=True)
    is_rust = rel_path.endswith(".rs")
    mutants: List[Dict[str, Any]] = []
    seen: set[Tuple[int, str]] = set()

    for idx, orig_line in enumerate(lines, 1):
        if allowed is not None and idx not in allowed:
            continue
        stripped = orig_line.strip()
        if not stripped or stripped.startswith(SKIP_LINE_PREFIXES):
            continue
        masked = mask_strings_and_comments(orig_line, is_rust=is_rust)
        for label, pattern, repl in LEXICAL_RULES:
            match = pattern.search(masked)
            if not match:
                continue
            mutated_line = orig_line[: match.start()] + repl + orig_line[match.end() :]
            if mutated_line == orig_line:
                continue
            key = (idx, mutated_line)
            if key in seen:
                continue
            seen.add(key)
            new_source = "".join(lines[: idx - 1] + [mutated_line] + lines[idx:])
            mutants.append(
                {
                    "file": rel_path,
                    "line": idx,
                    "operator": label,
                    "before": stripped,
                    "after": mutated_line.strip(),
                    "source": new_source,
                }
            )
    return mutants


def generate_python_mutants(
    source: str, rel_path: str, target_lines: Optional[Sequence[int]]
) -> List[Dict[str, Any]]:
    try:
        tree = ast.parse(source)
    except SyntaxError:
        return []

    allowed = set(target_lines) if target_lines is not None else None
    lines = source.splitlines(keepends=True)
    offsets = line_offsets(source)
    mutants: List[Dict[str, Any]] = []
    seen: set[Tuple[int, str]] = set()

    cmp_ops: Dict[type, Tuple[str, str]] = {
        ast.Eq: ("==", "!="),
        ast.NotEq: ("!=", "=="),
        ast.Lt: ("<", "<="),
        ast.LtE: ("<=", "<"),
        ast.Gt: (">", ">="),
        ast.GtE: (">=", ">"),
        ast.Is: (" is ", " is not "),
        ast.IsNot: (" is not ", " is "),
        ast.In: (" in ", " not in "),
        ast.NotIn: (" not in ", " in "),
    }
    bin_ops: Dict[type, Tuple[str, str]] = {
        ast.Add: ("+", "-"),
        ast.Sub: ("-", "+"),
        ast.Mult: ("*", "/"),
        ast.FloorDiv: ("//", "/"),
    }

    def add_mutant(
        lineno: int, label: str, before_line: str, after_line: str, new_source: str
    ) -> None:
        if new_source == source:
            return
        try:
            ast.parse(new_source)
        except SyntaxError:
            return
        key = (lineno, new_source)
        if key in seen:
            return
        seen.add(key)
        mutants.append(
            {
                "file": rel_path,
                "line": lineno,
                "operator": label,
                "before": before_line.strip(),
                "after": after_line.strip(),
                "source": new_source,
            }
        )

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", None)
        if lineno is None or lineno > len(lines):
            continue
        if allowed is not None and lineno not in allowed:
            continue
        orig_line = lines[lineno - 1]
        span = span_to_indices(lines, offsets, node)

        if isinstance(node, ast.Compare) and len(node.ops) == 1 and span:
            pair = cmp_ops.get(type(node.ops[0]))
            left_span = span_to_indices(lines, offsets, node.left)
            right_span = (
                span_to_indices(lines, offsets, node.comparators[0]) if node.comparators else None
            )
            if pair and left_span and right_span and left_span[1] <= right_span[0]:
                op_slice = source[left_span[1] : right_span[0]]
                if pair[0] in op_slice:
                    replaced_op = op_slice.replace(pair[0], pair[1], 1)
                    new_src = source[: left_span[1]] + replaced_op + source[right_span[0] :]
                    add_mutant(
                        lineno,
                        f"{pair[0].strip()} -> {pair[1].strip()}",
                        orig_line,
                        new_src.splitlines()[lineno - 1],
                        new_src,
                    )

        elif isinstance(node, ast.BoolOp) and span and len(node.values) >= 2:
            v0_span = span_to_indices(lines, offsets, node.values[0])
            v1_span = span_to_indices(lines, offsets, node.values[1])
            if v0_span and v1_span and v0_span[1] <= v1_span[0]:
                op_slice = source[v0_span[1] : v1_span[0]]
                if isinstance(node.op, ast.And) and "and" in op_slice:
                    replaced = re.sub(r"\band\b", "or", op_slice, count=1)
                    new_src = source[: v0_span[1]] + replaced + source[v1_span[0] :]
                    add_mutant(
                        lineno, "and -> or", orig_line, new_src.splitlines()[lineno - 1], new_src
                    )
                elif isinstance(node.op, ast.Or) and "or" in op_slice:
                    replaced = re.sub(r"\bor\b", "and", op_slice, count=1)
                    new_src = source[: v0_span[1]] + replaced + source[v1_span[0] :]
                    add_mutant(
                        lineno, "or -> and", orig_line, new_src.splitlines()[lineno - 1], new_src
                    )

        elif isinstance(node, ast.UnaryOp) and isinstance(node.op, ast.Not) and span:
            snippet = source[span[0] : span[1]]
            if snippet.startswith("not "):
                replaced = snippet[4:]
                new_src = source[: span[0]] + replaced + source[span[1] :]
                add_mutant(
                    lineno, "remove not", orig_line, new_src.splitlines()[lineno - 1], new_src
                )

        elif isinstance(node, ast.BinOp) and span:
            pair = bin_ops.get(type(node.op))
            left_span = span_to_indices(lines, offsets, node.left)
            right_span = span_to_indices(lines, offsets, node.right)
            if pair and left_span and right_span and left_span[1] <= right_span[0]:
                op_slice = source[left_span[1] : right_span[0]]
                if pair[0] in op_slice:
                    replaced_op = op_slice.replace(pair[0], pair[1], 1)
                    new_src = source[: left_span[1]] + replaced_op + source[right_span[0] :]
                    add_mutant(
                        lineno,
                        f"{pair[0].strip()} -> {pair[1].strip()}",
                        orig_line,
                        new_src.splitlines()[lineno - 1],
                        new_src,
                    )

        elif isinstance(node, ast.Constant) and span:
            if isinstance(node.value, bool):
                new_val = "False" if node.value else "True"
                new_src = source[: span[0]] + new_val + source[span[1] :]
                add_mutant(
                    lineno,
                    f"{node.value} -> {new_val}",
                    orig_line,
                    new_src.splitlines()[lineno - 1],
                    new_src,
                )
            elif isinstance(node.value, int) and node.value in (0, 1):
                new_val = "1" if node.value == 0 else "0"
                new_src = source[: span[0]] + new_val + source[span[1] :]
                add_mutant(
                    lineno,
                    f"{node.value} -> {new_val}",
                    orig_line,
                    new_src.splitlines()[lineno - 1],
                    new_src,
                )

        elif isinstance(node, ast.Return) and node.value is not None and span:
            if not (isinstance(node.value, ast.Constant) and node.value.value is None):
                new_src = source[: span[0]] + "return None" + source[span[1] :]
                add_mutant(
                    lineno,
                    "return -> return None",
                    orig_line,
                    new_src.splitlines()[lineno - 1],
                    new_src,
                )

    mutants.sort(key=lambda m: (str(m["file"]), int(m["line"]), str(m["operator"])))
    return mutants


def generate_mutants(
    source: str, rel_path: str, target_lines: Optional[Sequence[int]]
) -> List[Dict[str, Any]]:
    if rel_path.endswith(".py"):
        return generate_python_mutants(source, rel_path, target_lines)
    if rel_path.endswith(TEXT_MUTATE_EXTS):
        return generate_lexical_mutants(source, rel_path, target_lines)
    return []


def run_cmd(cmd: str, cwd: str, timeout: int) -> Tuple[int, bool]:
    env = _clean_subprocess_env()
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
        return proc.returncode, False
    except subprocess.TimeoutExpired:
        return -1, True


def copy_project(repo: str, dest: str) -> None:
    def ignore(_src: str, names: List[str]) -> List[str]:
        skip = {
            ".git",
            "__pycache__",
            ".pytest_cache",
            ".mypy_cache",
            ".ruff_cache",
            ".DS_Store",
            "node_modules",
            ".venv",
            "venv",
            "build",
            "dist",
            "target",
            "_local_archive",
            "htmlcov",
            ".next",
            ".tox",
            ".eggs",
        }
        return [n for n in names if n in skip or n.endswith((".pyc", ".egg-info"))]

    # symlinks=False ensures mutating files in scratch can never write through a symlink to live files.
    shutil.copytree(repo, dest, dirs_exist_ok=True, symlinks=False, ignore=ignore)


def _resolve_contained_relpath(repo: str, user_path: str) -> str:
    """Resolve user_path and enforce strict containment inside repo (prevents sandbox escape)."""
    repo_real = os.path.realpath(repo)
    raw = user_path.strip()
    if not raw:
        raise RuntimeError("empty file path in --files")
    if os.path.isabs(raw):
        cand_real = os.path.realpath(raw)
    else:
        cand_real = os.path.realpath(os.path.join(repo_real, raw))
    try:
        if os.path.commonpath([repo_real, cand_real]) != repo_real:
            raise RuntimeError(f"path escapes repository root: {user_path}")
    except ValueError as exc:
        raise RuntimeError(f"path escapes repository root: {user_path}") from exc
    if not os.path.isfile(cand_real):
        raise RuntimeError(f"file not found: {user_path}")
    rel = os.path.relpath(cand_real, repo_real).replace("\\", "/")
    if rel.startswith("..") or os.path.isabs(rel):
        raise RuntimeError(f"path escapes repository root: {user_path}")
    return rel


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
        "--cmd", required=True, help="test command that must exit 0 on unmodified code"
    )
    parser.add_argument("--repo", default=".", help="project root directory (default: .)")
    parser.add_argument(
        "--base", default="HEAD", help="git base revision for diff scope (default: HEAD)"
    )
    parser.add_argument(
        "--files", nargs="+", help="explicit source files (relative to --repo) instead of git diff"
    )
    parser.add_argument(
        "--include-tests", action="store_true", help="also mutate test files in git diff"
    )
    parser.add_argument(
        "--max-mutants",
        type=int,
        default=10,
        help="cap on mutants tested (default: 10, must be >= 1)",
    )
    parser.add_argument(
        "--timeout", type=int, default=30, help="seconds per mutant run (default: 30, must be >= 1)"
    )
    parser.add_argument(
        "--json", dest="json_out", help="write structured mutation report to JSON file"
    )
    return parser


def _interleave_mutants_round_robin(
    groups: Sequence[Sequence[Dict[str, Any]]],
) -> List[Dict[str, Any]]:
    """Interleave mutants round-robin across changed files so --max-mutants never starves later files."""
    interleaved: List[Dict[str, Any]] = []
    max_len = max((len(g) for g in groups), default=0)
    for idx in range(max_len):
        for group in groups:
            if idx < len(group):
                interleaved.append(group[idx])
    return interleaved


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.max_mutants < 1:
        print("mutate_diff.py: error: --max-mutants must be >= 1", file=sys.stderr)
        return 2
    if args.timeout < 1:
        print("mutate_diff.py: error: --timeout must be >= 1", file=sys.stderr)
        return 2

    repo = os.path.abspath(args.repo)
    if not os.path.isdir(repo):
        print(f"mutate_diff.py: error: not a directory: {repo}", file=sys.stderr)
        return 2

    try:
        if args.files:
            targets: Dict[str, Optional[List[int]]] = {}
            for raw_rel in args.files:
                norm_rel = _resolve_contained_relpath(repo, raw_rel)
                targets[norm_rel] = None
        else:
            targets = dict(
                changed_source_lines(repo, args.base, args.include_tests, include_untracked=True)
            )
    except RuntimeError as exc:
        print(f"mutate_diff.py: error: {exc}", file=sys.stderr)
        return 2

    per_file_mutants: List[List[Dict[str, Any]]] = []
    originals: Dict[str, str] = {}
    for rel, lines in sorted(targets.items()):
        full = os.path.join(repo, rel)
        if not os.path.isfile(full):
            continue
        with open(full, encoding="utf-8", errors="replace") as handle:
            src = handle.read()
        originals[rel] = src
        file_muts = generate_mutants(src, rel, lines)
        if file_muts:
            per_file_mutants.append(file_muts)

    all_mutants = _interleave_mutants_round_robin(per_file_mutants)
    truncated = len(all_mutants) > args.max_mutants
    mutants = all_mutants[: args.max_mutants]

    with tempfile.TemporaryDirectory(prefix="mutate-diff-") as scratch:
        scratch_real = os.path.realpath(scratch)
        copy_project(repo, scratch)
        base_code, base_timeout = run_cmd(args.cmd, scratch, args.timeout)
        if base_code != 0 or base_timeout:
            detail = f"timed out after {args.timeout}s" if base_timeout else f"exited {base_code}"
            print(
                f"mutate_diff.py: error: baseline test command failed ({detail}); fix baseline first",
                file=sys.stderr,
            )
            return 2

        if not mutants:
            print("MUTATE: CLEAN (0 mutable lines in scope)")
            if args.json_out:
                _write_json_report(
                    args.json_out,
                    {
                        "verdict": "CLEAN",
                        "total": 0,
                        "generated": len(all_mutants),
                        "killed": 0,
                        "survived": [],
                        "timed_out": 0,
                    },
                )
            return 0

        killed = 0
        timed_out = 0
        survived: List[Dict[str, Any]] = []
        start = time.monotonic()

        for mut in mutants:
            rel = str(mut["file"])
            target_path = os.path.realpath(os.path.join(scratch_real, rel))
            if os.path.commonpath([scratch_real, target_path]) != scratch_real:
                raise RuntimeError(f"mutant target escaped sandbox: {rel}")
            try:
                with open(target_path, "w", encoding="utf-8") as handle:
                    handle.write(str(mut["source"]))
                rc, to = run_cmd(args.cmd, scratch, args.timeout)
            finally:
                with open(target_path, "w", encoding="utf-8") as handle:
                    handle.write(originals[rel])
            if to:
                timed_out += 1
                killed += 1
            elif rc != 0:
                killed += 1
            else:
                survived.append(
                    {
                        "file": rel,
                        "line": mut["line"],
                        "operator": mut["operator"],
                        "before": mut["before"],
                        "after": mut["after"],
                    }
                )

    elapsed = round(time.monotonic() - start, 2)
    tested = len(mutants)
    print(
        f"scope: {len(targets)} file(s), {tested} mutant(s) tested in {elapsed}s"
        + (f" (capped from {len(all_mutants)})" if truncated else "")
    )
    for item in survived:
        print(
            f"SURVIVED {item['file']}:{item['line']} [{item['operator']}] {item['before']}  ==>  {item['after']}"
        )
    verdict = "CLEAN" if not survived else "SURVIVORS"
    print(f"MUTATE: {verdict} ({killed} killed, {len(survived)} survived, {timed_out} timed out)")
    if args.json_out:
        _write_json_report(
            args.json_out,
            {
                "verdict": verdict,
                "total": tested,
                "generated": len(all_mutants),
                "killed": killed,
                "timed_out": timed_out,
                "survived": survived,
            },
        )
    return 0 if not survived else 1


if __name__ == "__main__":
    sys.exit(main())
