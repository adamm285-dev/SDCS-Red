<div align="center">

# SDCS Red (v2.3)

### *Two-Part Cold-Context Adversarial Code Auditor & Zero-Dependency AST/Mutation Toolchain*

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![DOI](https://zenodo.org/badge/DOI/10.5281/zenodo.24771680.svg)](https://doi.org/10.5281/zenodo.24771680)
[![Python 3.10+ Stdlib Only](https://img.shields.io/badge/Dependencies-Python%203.10%2B%20Stdlib%20Only-green.svg)]()
[![Polyglot Coverage](https://img.shields.io/badge/Polyglot-12%2B%20Languages-success.svg)]()
[![Agents: Antigravity | Claude | Cursor | Codex](https://img.shields.io/badge/Agents-Antigravity%20%7C%20Claude%20%7C%20Cursor%20%7C%20Codex-purple.svg)]()

<br/>

**Stop warm self-reviews from certifying broken code behind green tests.**  
SDCS Red v2.3 pairs an **unscripted first-principles cold-context attack** (Part 1) with three zero-dependency deterministic Python scripts: read-only static pre-scanning (`red_prescan.py`), round-robin diff-scoped AST mutation testing (`mutate_diff.py`), and baseline-fail/fix-pass verification (`prove_diff.py`), closed by a Deletion Pass and a 3-part Claim-Check Receipt (Part 2).

<br/>

[Key Components](#key-components) •
[Why Two-Part v2.3](#why-two-part-v23) •
[Dual Modes](#dual-modes) •
[Optional 7-Bucket Reference](#optional-7-bucket-reference-matrix) •
[Polyglot Coverage](#polyglot-static-coverage) •
[Verification Receipt](#verification-receipt-contract) •
[Quick Start](#quick-start)

---

</div>

## Key Components

| Unscripted Cold Attack (Part 1) | Read-Only Pre-Scan (`red_prescan.py`) | Round-Robin Diff Mutation (`mutate_diff.py`) | Baseline-Fail Proof (`prove_diff.py`) |
| :---: | :---: | :---: | :---: |
| Fresh read-only reviewer hunts math, logic, precision, and invariant bugs without form-filling boilerplate. | Sub-second AST/polyglot scan with `SDCS_NO_TELEMETRY=1` isolation; never imports untrusted repo code. | Mutates changed lines in an isolated temp sandbox across every changed file; surviving mutants exit `1`. | Stages new tests onto the unpatched base commit to prove they fail before the fix and pass after. |

---

## Why Two-Part v2.3

When the same chat session writes a patch and reviews it, it shares its own simplifying assumptions and treats `pytest` exit `0` as proof.

Controlled ablations comparing plain cold review, our earlier mandatory 7-bucket checklist, and Two-Part v2.3 showed two complementary failure modes:
1. **Mandatory 7-bucket form-filling diluted deep bug hunting:** Forcing a frontier model to fill 7 fixed prose sections and a traceability table nearly doubled tool calls and missed deep algorithmic bugs that an unscripted cold prompt caught immediately.
2. **Plain cold review missed structural and test-suite blind spots:** Without deterministic mutation testing and static pre-scanning, plain cold review missed hollow unit tests, dead fields, and untested safety gates.

As of **v2.3**, SDCS Red drops mandatory 7-bucket prose boilerplate and splits every audit into two lean steps:
1. **Part 1 (Primary: Unscripted First-Principles Attack):** Spend full reasoning depth hunting real correctness, math, incentive, precision, and boundary defects with hard-failing temp-dir reproduction probes.
2. **Part 2 (Deterministic Mechanical Pass & Receipt):** Review `red_prescan.py` flags, run one focused diff-scoped `mutate_diff.py` pass (plus `prove_diff.py` when tests changed), run a brief **Deletion / Cynical Outsider Pass**, and emit the mandatory 3-part Claim-Check Receipt.

---

## Dual Modes

### Mode 1: Cold-Context Subagent Self-Audit
*Triggered on `"double-check your work"`, `"run another round"`, `"audit this"`, or `"sdcs-red"`:*
- Records baseline `git status --porcelain` and `git diff --stat`.
- Runs `red_prescan.py` on `--git-diff` (supports single refs like `HEAD~1` and ranges like `HEAD~1..HEAD`).
- Spawns a fresh, strictly read-only cold reviewer following Two-Part v2.3 (Part 1 unscripted attack, Part 2 mechanical scripts + Deletion Pass + Claim-Check Receipt).
- Mechanically verifies zero reviewer edits to the repository before the primary builder applies minimal fixes.

### Mode 2: Cross-Model Adversarial Review Waves
*Triggered on `"adversarial review with Claude"` or high-stakes changes:*
- Dispatches read-only cross-model reviewers so a model family never grades its own work.
- Reviewers post severity-ordered findings, hard-failing probes, and optional suggested snippets; only the primary builder modifies files.

---

## Optional 7-Bucket Reference Matrix

`references/attack_matrix.md` remains bundled as a compact mental lookup reference (emitted as full `Bucket 1..7` sections + `REQ-1..REQ-N` table only when auditing a formal `SPEC.md` or when explicitly requested):

1. Hollow Wiring & Dead Islands
2. Sharp-Edges & Gate/Interlock Bypass (including Benign-Work & Backward-Compatibility checks)
3. Parser, Regex & Markdown Poisoning
4. Idempotency & Partial-Failure Rollback
5. Latency, Caching & Subprocess Budget
6. Cross-Module Parity & Diff-Scoped Mutation Checks
7. Spec-to-Code Completeness & Deletion / Cynical Outsider Check

---

## Polyglot Static Coverage

`red_prescan.py` parses static syntax offline without importing or executing untrusted repository code:

```text
├── Python              Full AST inspection, parameter shadowing, unused args, loop hazards, MCP docstring checks
├── Systems Languages   C/C++/CUDA (.c, .cpp, .cu, .h), Rust (.rs), Go (.go), nanobind/pybind11 .none() guards
├── Web & Mobile        TypeScript/JavaScript (.ts, .tsx, .js, .mjs, .cjs), Dart (.dart)
└── Shell & Batch       Bash/Zsh (.sh), Windows Batch (.bat), PowerShell (.ps1)
```

---

## Verification Receipt Contract

Every audit concludes with an explicit 3-part Claim-Check Receipt:

```markdown
### Verification Receipt
- Checked: [Exact test commands, files, and line ranges verified]
- Broke it: [Hard-failing assertion probes, negative/benign controls, and mutant kill results]
- Not checked: [Explicit list of unread/unscanned in-scope files and mocked/unrun live surfaces]
```

**No-Silent-Null Rule:** Probes under `Broke it:` must terminate non-zero on failure (`assert`, `pytest.raises`, `process.exit(1)`). Diagnostic scripts that print output and exit `0` are rejected.

---

## Quick Start

### Install as an Agent Plugin or Skill
- **Antigravity Plugin:**
  ```bash
  agy plugin install https://github.com/adamm285-dev/SDCS-Red
  ```
- **Claude Code / Cursor / Codex (`skills.sh`):**
  ```bash
  npx skills add adamm285-dev/SDCS-Red
  ```

### Direct CLI Usage (Python 3.10+ Stdlib Only)
```bash
# 1. Read-only static pre-scan on a commit range (zero side effects)
python scripts/red_prescan.py --repo-root . --git-diff HEAD~1..HEAD --compact --json

# 2. Diff-scoped AST mutation pass in an isolated temp sandbox (round-robin across files)
python scripts/mutate_diff.py --repo . --base HEAD~1 --max-mutants 12 --cmd "pytest -q"

# 3. Verify newly added tests fail on base commit and pass on HEAD
python scripts/prove_diff.py --repo . --base HEAD~1 --cmd "pytest -q"
```

---

<div align="center">

Released under the [Apache License 2.0](LICENSE).  
Part of the **Spec-Driven Cognitive Scaffolding (SDCS)** ecosystem.

</div>
