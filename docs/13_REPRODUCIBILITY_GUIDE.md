# 13 — End-to-End Reproducibility Guide

**Target Platform:** Windows 10/11 (PowerShell 5.1, 16 GB RAM, CPU-only) · **Package Version:** `0.1.0.dev0`

> [!NOTE]
> All PowerShell examples below use `;` (or separate lines) rather than POSIX `&&`/`||` syntax for full Windows PowerShell 5.1 compatibility.

## 1. Prerequisites & Environment Baseline

- **Python:** Use Python `3.13.1` via `py -3.13` (per [ADR-002](05_DECISIONS_ADR.md#adr-002-python-runtime-baseline)).
  - Do **not** use `py -3.12` (`KI-001`, broken host launcher entry).
  - Do **not** use global Python `3.14` (`KI-002`, unrelated global packages; never pass `--system-site-packages`).
- **Bundled SQLite:** `3.45.3` (supports `STRICT` tables required since M5).
- **Verified `.venv` Package Versions (from [`docs/11_DEPENDENCY_REGISTER.md`](11_DEPENDENCY_REGISTER.md)):**
  - Runtime: `pydantic==2.14.4` (`pydantic_core==2.50.5`, `annotated-types==0.8.0`, `typing-inspection==0.4.5`, `typing_extensions==4.16.0`)
  - Dev/Build: `hatchling==1.33.0`, `pytest==9.2.0`, `pytest-cov==7.1.0`, `ruff==0.17.8`, `mypy==2.5.0`

## 2. Isolated Virtual Environment & Editable Install

From the repository root:

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

On slow or intermittent connections, increase timeout/retries:

```powershell
.venv\Scripts\python.exe -m pip install --default-timeout=120 --retries 10 -e ".[dev]"
```

Quick sanity check (Python version, SQLite `STRICT`, package import):

```powershell
.venv\Scripts\python.exe -c "import sqlite3, sys, agentops; print(sys.version.split()[0], sqlite3.sqlite_version, agentops.__version__, agentops.__file__)"
```

## 3. Quality Gates, Tests, & Quickstart Walkthrough

Run all quality gates (lint, format, strict type checks, full test suite, and the `LOST_ACK` quickstart):

```powershell
.venv\Scripts\python.exe -m ruff check src tests examples
.venv\Scripts\python.exe -m ruff format --check src tests examples
.venv\Scripts\python.exe -m mypy src tests examples
.venv\Scripts\python.exe -m pytest -v
.venv\Scripts\python.exe examples\quickstart_lost_ack.py
```

Confirm zero stray SQLite runtime files remain in the repository tree:

```powershell
Get-ChildItem -Recurse -Include *.db,*.db-wal,*.db-shm | Where-Object { $_.FullName -notlike '*\.mypy_cache\*' }
```

## 4. Reproducing M8 Benchmark & M11 Windows Profile

Re-run the 5-seed M8 benchmark (writing to a temporary output folder so committed baseline artifacts stay intact):

```powershell
.venv\Scripts\python.exe -m agentops.benchmark --seeds 1,2,3,4,5 --splits dev,held_out --output-dir "$env:TEMP\agentops_repro_m8" --prefix m8_repro
```

To regenerate the canonical committed paths, pass `--output-dir docs/benchmarks --prefix m8_v1`.

Re-run the M11 CPU/memory/SQLite-WAL Windows profile:

```powershell
.venv\Scripts\python.exe -m agentops.benchmark.profiling --iterations 50 --chain-sizes 100,1000 --output "$env:TEMP\agentops_repro_m11\m11_profile_repro.json"
```

### Recorded Baseline Reference Metadata

From [`docs/benchmarks/m8_v1_results.json`](benchmarks/m8_v1_results.json) and [`docs/benchmarks/m11_profile_v1.json`](benchmarks/m11_profile_v1.json):

| Field | Recorded Value |
| --- | --- |
| `scenario_set_version` | `1.0.0` |
| `dev` Seed-1 Digest | `3cd52a6ec6b3b5e0a73eb291db352b2029dff292a297f4fc88288a5ae55512ed` |
| `held_out` Seed-1 Digest | `28d254853ca974e40482305c209ac775013a189d48af63096824965bd2a5965b` |
| `baseline_c_mode` | `modeled_in_simulator` |
| `latency_percentile_method` | `nearest_rank` |
| `python_version` / `sqlite_version` | `3.13.1` / `3.45.3` |
| `git_commit` *(current uncommitted workspace)* | `uncommitted_head` *(expected until baseline `git commit` is recorded by owner)* |

## 5. Wheel Build, Payload Inspection, & Fresh-`.venv` Verification

Build a non-editable wheel into a temporary directory outside the repository and audit its ZIP archive (requires network access or a local wheelhouse containing `hatchling>=1.25` and `pydantic>=2.12,<3`):

```powershell
$wheelDir = Join-Path $env:TEMP "agentops_wheel_verify"
$cleanVenv = Join-Path $env:TEMP "agentops_clean_venv"
New-Item -ItemType Directory -Force -Path $wheelDir | Out-Null

# Build wheel only (no editable link)
.venv\Scripts\python.exe -m pip wheel --no-deps --wheel-dir $wheelDir .

# Audit wheel contents, size, and SHA-256
.venv\Scripts\python.exe -c "import hashlib, pathlib, zipfile; whl = next(pathlib.Path(r'$wheelDir').glob('agentops-*.whl')); print('wheel:', whl.name, 'bytes:', whl.stat().st_size, 'sha256:', hashlib.sha256(whl.read_bytes()).hexdigest()); names = zipfile.ZipFile(whl).namelist(); print('py.typed:', 'agentops/py.typed' in names); print('excluded_ok:', not any(n.startswith(('tests/', 'docs/', 'examples/', '.git/', '.venv/')) or n.endswith('.db') for n in names))"
```

Install the built wheel into a clean, isolated virtual environment and run smoke commands from `$env:TEMP` (outside `src/` so Python cannot fall back to source imports):

```powershell
$repoRoot = (Get-Location).Path
$exampleScript = Join-Path $repoRoot "examples\quickstart_lost_ack.py"
$whlFile = (Get-ChildItem $wheelDir -Filter "agentops-*.whl" | Select-Object -First 1).FullName

py -3.13 -m venv $cleanVenv
& "$cleanVenv\Scripts\python.exe" -m pip install $whlFile

Push-Location $env:TEMP
& "$cleanVenv\Scripts\python.exe" -c "import agentops; print(agentops.__version__, agentops.__file__)"
& "$cleanVenv\Scripts\python.exe" $exampleScript
& "$cleanVenv\Scripts\python.exe" -m agentops.benchmark --help
& "$cleanVenv\Scripts\python.exe" -m agentops.benchmark.profiling --help
Pop-Location

# Remove temporary verification folders
Remove-Item -Recurse -Force $wheelDir, $cleanVenv
```

*(In strictly offline/sandboxed runs where `pip` cannot reach PyPI and `hatchling`/`pydantic` `.whl` files are not pre-populated in a local wheelhouse, point `--find-links` with `--no-index` to your offline wheelhouse directory.)*

## 6. Honest Scope & Limitations

- **Modeled Baselines (`modeled_in_simulator`):** Baseline C is modeled inside the deterministic simulator and SQLite ledger rather than invoking live external Temporal or LangGraph servers (M9 deferred).
- **Split Similarity (`KI-020`):** M8 v1 `dev` and `held_out` splits instantiate the same 12 deterministic fault structures with varied seeds/parameters, producing identical aggregate ratios across splits.
- **Audit Tamper Evidence (`KI-008`):** SQLite `BEFORE UPDATE`/`DELETE` triggers and SHA-256 hash chaining detect post-hoc row tampering via `verify_chain()`, but do not prevent file replacement/truncation by a local OS actor with disk write permissions.
- **Windows NTFS Timing Variance:** Wall-clock latency varies with background NTFS flush/AV activity under `PRAGMA synchronous = FULL`; durability defaults are intentionally preserved in production `SQLiteEventLedger`.
- **Root License (`KI-011`):** Root `LICENSE` file and `[project].license` metadata remain unset pending owner selection.
