"""Zero-dependency standalone regression suite for SDCS-Red scripts."""
from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "scripts"


def _load_mod(name: str, filename: str):
    spec = importlib.util.spec_from_file_location(name, SCRIPTS_DIR / filename)
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_all_three_mirror_trees_in_sync_and_no_em_dashes() -> None:
    rels = (
        "SKILL.md",
        "references/attack_matrix.md",
        "scripts/red_prescan.py",
        "scripts/mutate_diff.py",
        "scripts/prove_diff.py",
    )
    roots = (
        REPO_ROOT,
        REPO_ROOT / ".agents" / "skills" / "sdcs-red",
        REPO_ROOT / "skills" / "sdcs-red",
    )
    for rel in rels:
        base_bytes = (roots[0] / rel).read_bytes()
        assert "\u2014" not in base_bytes.decode("utf-8"), f"Em-dash in {rel}"
        for other in roots[1:]:
            assert (other / rel).read_bytes() == base_bytes, f"Mirror drift in {other / rel}"


def test_prescan_host_protection_compact_and_diff_safety(tmp_path: Path) -> None:
    mod = _load_mod("standalone_prescan", "red_prescan.py")

    # Secret scrubbing + reject untrusted repo CWD sdcs.BAT
    os.environ["SDCS_AUDIT_SECRET_KEY"] = "TOP_SECRET"
    try:
        assert "SDCS_AUDIT_SECRET_KEY" not in mod._clean_subprocess_env()
    finally:
        os.environ.pop("SDCS_AUDIT_SECRET_KEY", None)

    untrusted = tmp_path / "untrusted"
    untrusted.mkdir()
    (untrusted / "sdcs.BAT").write_text("@echo RCE\n", encoding="utf-8")
    old_cwd = os.getcwd()
    try:
        os.chdir(untrusted)
        found = mod._safe_which_sdcs(untrusted)
        assert found is None or not mod._is_within(Path(found), untrusted)
    finally:
        os.chdir(old_cwd)

    # Non-git fallback with --git-diff --compact preserves HIGH hazards & collapses CLI surface
    proj = tmp_path / "proj"
    (proj / "src").mkdir(parents=True)
    (proj / "src" / "app.py").write_text(
        "import argparse, subprocess\n"
        "def main():\n"
        "    p = argparse.ArgumentParser()\n"
        "    p.add_argument('--a'); p.add_argument('--b'); p.add_argument('--c')\n"
        "    for i in range(2):\n"
        "        subprocess.run(['echo', str(i)], check=False)\n",
        encoding="utf-8",
    )
    proc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "red_prescan.py"), "--repo-root", str(proj), "--git-diff", "--compact", "--min-priority", "HIGH", "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
    data = json.loads(proc.stdout)
    assert data["scope_mode"] == "repo_default"
    assert data["compact_summary"]["cli_surface_collapsed"] >= 2
    assert any(h["priority"] == "HIGH" for h in data["hot_path_hazards"])


def test_mutate_and_prove_sandbox_utf8_and_bounds(tmp_path: Path) -> None:
    mmod = _load_mod("standalone_mutate", "mutate_diff.py")

    # UTF-8 col_offset, inline if-return, Compare string literal, Rust lifetime
    src = (
        'def check(x, s):\n'
        '    msg = "café €→"; ok = x > 0\n'
        '    if x < 0: return -1\n'
        '    flag = "a == b" == s\n'
        '    return (\n'
        '        ok and flag\n'
        '    )\n'
    )
    ops = {(m["line"], m["operator"]): m["after"] for m in mmod.generate_python_mutants(src, "m.py", None)}
    assert (2, "> -> >=") in ops
    assert (3, "return -> return None") in ops and ops[(3, "return -> return None")].startswith("if x < 0:")
    assert (4, "== -> !=") in ops and '"a == b" != s' in ops[(4, "== -> !=")]
    assert (5, "return -> return None") in ops

    # Sandbox escape rejected
    outside = tmp_path / "outside.py"
    outside.write_text("x = 1\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.py").write_text("def f(x):\n    return x > 0\n", encoding="utf-8")
    p_esc = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "mutate_diff.py"), "--repo", str(repo), "--files", str(outside), "--cmd", "echo ok"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_esc.returncode == 2
    assert outside.read_text(encoding="utf-8") == "x = 1\n"


def test_anti_overhardening_and_smoke_guardrails_present() -> None:
    skill_text = (REPO_ROOT / "SKILL.md").read_text(encoding="utf-8")
    matrix_text = (REPO_ROOT / "references" / "attack_matrix.md").read_text(encoding="utf-8")
    assert "Anti-Over-Hardening, Compatibility & Real-Runtime Smoke Guardrails" in skill_text
    assert "Risk-Tiered Scope & 1-Round Stop Rule" in skill_text
    assert "Real-Runtime Smoke Gate & No Auto-Push" in skill_text
    assert "Deletion / Cynical Outsider Pass" in skill_text
    assert "Benign-Work & Backward-Compatibility Check" in matrix_text
    assert "Mocked-Pass Honesty" in matrix_text
    assert "Deletion / Cynical Outsider Check" in matrix_text


def test_prescan_read_only_and_mutate_round_robin_sampling(tmp_path: Path) -> None:
    mod = _load_mod("standalone_prescan_ro", "red_prescan.py")
    assert mod._clean_subprocess_env().get("SDCS_NO_TELEMETRY") == "1"

    repo = tmp_path / "rr_repo"
    (repo / "src").mkdir(parents=True)
    (repo / "src" / "a.py").write_text("def a(x):\n    return x > 0 and x < 10\n", encoding="utf-8")
    (repo / "src" / "b.py").write_text("def b(y):\n    return y > 0 and y < 10\n", encoding="utf-8")
    (repo / "src" / "c.py").write_text("def c(z):\n    return z > 0 and z < 10\n", encoding="utf-8")

    p_scan = subprocess.run(
        [sys.executable, str(SCRIPTS_DIR / "red_prescan.py"), "--repo-root", str(repo), "--json"],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_scan.returncode == 0, p_scan.stderr
    assert not (repo / ".sdcs").exists()

    json_out = tmp_path / "rr_mut.json"
    p_mut = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "mutate_diff.py"),
            "--repo",
            str(repo),
            "--files",
            "src/a.py",
            "src/b.py",
            "src/c.py",
            "--max-mutants",
            "3",
            "--json",
            str(json_out),
            "--cmd",
            f"{sys.executable} -c \"print('ok')\"",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert p_mut.returncode == 1, p_mut.stdout + p_mut.stderr
    report = json.loads(json_out.read_text(encoding="utf-8"))
    assert report["total"] == 3
    sampled = {item["file"].replace("\\", "/") for item in report["survived"]}
    assert sampled == {"src/a.py", "src/b.py", "src/c.py"}


