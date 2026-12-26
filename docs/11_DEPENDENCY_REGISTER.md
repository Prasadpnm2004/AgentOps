# 11 — Dependency and License Register

**Status:** Living Register · **Last Updated:** 2026-12-24

**Policy:** Every new dependency requires license, maintenance, Windows wheel, Python `>=3.12` compatibility, and CPU/RAM verification before installation. **Open-source software** and **open-weight models** are tracked separately (AgentOps v1 uses **zero** ML/LLM models).

*Legend:* `Observed Local (Py 3.14)` = pre-installed globally on host (NOT used inside project `.venv`); `Verified Web` = PyPI/docs search performed 2026-12-24; `Metadata Verified` = inspected from installed `.venv` wheel `METADATA` (to be populated during `AOPS-001` / M1+).

## 1. Approved Build & Dev Tooling (Introduced in M0: `AOPS-001`)

| Package | Role | Kind | Target Constraint | Latest Observed (Web, 2026-12-24) | Installed in `.venv` (Py 3.13.1) | Local Global 3.14 | License (Metadata-Verified) | Py 3.12–3.14 / Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `hatchling` | PEP 517 build backend | OSS | `>=1.25` | Checked | `1.33.0` *(ephemeral PEP 517 build env; not in `.venv` `site-packages`)* | Not checked | `MIT` (`License-Expression: MIT`; `License-File: LICENSE.txt`) | Pure Python | Metadata Verified (`hatchling-1.33.0-py3-none-any.whl`) |
| `pytest` | Test runner | OSS | `>=8.0` | `9.2.0` | `9.2.0` | `9.1.1` | `MIT` (`License-Expression: MIT`; `License-File: LICENSE`) | Py 3.10+, pure Python | Metadata Verified (`.venv`) |
| `pytest-cov` | Coverage plugin | OSS | `>=5.0` | Checked | `7.1.0` | `7.1.0` | `MIT` (`License-Expression: MIT`; `Classifier: MIT License`; `License-File: LICENSE`) | Pure Python | Metadata Verified (`.venv`) |
| `ruff` | Linter & formatter | OSS | `>=0.8` | `0.17.7` | `0.17.8` | `0.16.0` | `MIT` (`License-Expression: MIT`; `License-File: LICENSE`) | Pre-built Windows binary wheel (`win_amd64`) | Metadata Verified (`.venv`) |
| `mypy` | Static type checker | OSS | `>=1.14` | `2.5.0` | `2.5.0` | `2.3.0` | `MIT` (`License-Expression: MIT`; `License-File: LICENSE`; bundled `mypy/typeshed/LICENSE` is `Apache-2.0`) | Windows `cp313-win_amd64` wheel | Metadata Verified (`.venv`) |

*Note on `hatchling`:* `pip install -e ".[dev]"` executes `hatchling` inside an ephemeral PEP 517 build-isolation environment rather than persisting it in `.venv\Lib\site-packages`. Its exact version and `METADATA`/`LICENSE.txt` were verified directly from the cached `hatchling-1.33.0-py3-none-any.whl` used during the build.

### 1.1 Transitive & Environment Dependencies Installed in `.venv` (`AOPS-001`)

All packages below were installed in `.venv` by `python -m venv` or `pip install -e ".[dev]"` and verified directly from `.venv\Lib\site-packages\*.dist-info\METADATA` (and bundled license files where `License` / `License-Expression` was blank or non-trivial):

| Package | Version (`.venv`) | Pulled By | `License-Expression` / `License` Metadata | Metadata & License File Inspection Notes |
| --- | --- | --- | --- | --- |
| `ast_serialize` | `0.13.1` | `mypy` | `License-Expression: MIT` | `License-File: LICENSE`, `crates/LICENSE`. |
| `colorama` | `0.4.6` | `pytest` (Windows) | `License-Expression`: *(none)*; `License`: *(none)* | Only `Classifier: License :: OSI Approved :: BSD License`. Inspected `METADATA` & `licenses/LICENSE.txt`: 3-clause BSD (`Copyright (c) 2010 Jonathan Hartley`). |
| `coverage` | `7.18.0` | `pytest-cov` | `License-Expression`: *(none)*; `License: Apache-2.0` | Inspected `METADATA`, `LICENSE.txt` (Apache License 2.0), and `NOTICE.txt`. |
| `iniconfig` | `2.3.1` | `pytest` | `License-Expression: MIT` | `License-File: LICENSE`. |
| `librt` | `0.17.0` | `mypy` | `License-Expression: MIT` | `License-File: LICENSE`. |
| `mypy_extensions` | `1.2.0` | `mypy` | `License-Expression: MIT` | `License-File: LICENSE`. |
| `packaging` | `26.4` | `pytest` | `License-Expression: Apache-2.0 OR BSD-2-Clause` | Dual-licensed; inspected `LICENSE`, `LICENSE.APACHE`, `LICENSE.BSD`. |
| `pathspec` | `1.1.1` | `mypy` | `License-Expression`: *(none)*; `License`: *(none)* | Only `Classifier: License :: OSI Approved :: Mozilla Public License 2.0 (MPL 2.0)`. Inspected `METADATA` & `licenses/LICENSE`: Mozilla Public License Version 2.0 (`MPL-2.0`, file-level weak copyleft, dev-only). |
| `pluggy` | `1.7.0` | `pytest` | `License-Expression`: *(none)*; `License: MIT` | `Classifier: License :: OSI Approved :: MIT License`; `License-File: LICENSE`. |
| `Pygments` | `2.21.1` | `pytest` | `License-Expression: BSD-2-Clause` | `License-File: AUTHORS`, `LICENSE`. |
| `typing_extensions` | `4.16.0` | `mypy` | `License-Expression: PSF-2.0` | `License-File: LICENSE`. |
| `pip` | `24.3.1` | `python -m venv` | `License-Expression`: *(none)*; `License: MIT` | `Classifier: License :: OSI Approved :: MIT License`; `License-File: LICENSE.txt`, `AUTHORS.txt`. |

*Note on `agentops` (`0.1.0.dev0` editable install):* Project `License` / `License-Expression` metadata and root `LICENSE` file remain intentionally unset pending owner decision.

## 2. Approved Runtime Dependencies

| Package | Role | Kind | Target Constraint / Milestone | Latest Observed (Web, 2026-12-24) | Installed in `.venv` (Py 3.13.1) | Local Global 3.14 | License (Metadata-Verified) | Py 3.12–3.14 / Windows | Verification Status |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Python stdlib (`sqlite3`, `hashlib`, `json`, `datetime`, `typing`, `random`) | Core runtime, ledger, hashing | OSS (PSF) | M0+ | Python 3.13.1 (SQLite `3.45.3`), 3.14.0 (SQLite `3.50.4`) | Stdlib (`3.13.1`) | Yes | PSF License 2.0 | Native Windows | Primary preference |
| `pydantic` (+ `pydantic-core` Rust engine) | Contract & AST validation | OSS | `>=2.12,<3` (M1: `AOPS-002`) | `2.14.4` (Nov 2026) | `2.14.4` | `2.13.4` (`pydantic_core 2.46.4`) | `MIT` (`License-Expression: MIT`; `License-File: LICENSE`) | Py 3.12–3.14 (`>=2.12`); pure Python + `pydantic_core` Windows `cp313-win_amd64` wheel | Metadata Verified (`.venv`); do **not** use legacy `pydantic.v1` namespace |

### 2.1 Runtime Transitive Dependencies Installed in `.venv` (`AOPS-002`)

| Package | Version (`.venv`) | Pulled By | `License-Expression` / `License` Metadata | Metadata & License File Inspection Notes |
| --- | --- | --- | --- | --- |
| `pydantic_core` | `2.50.5` | `pydantic` | `License-Expression: MIT` | `License-File: LICENSE` (Windows `cp313-win_amd64` wheel). |
| `annotated-types` | `0.8.0` | `pydantic` | `License-Expression: MIT` | `Classifier: License :: OSI Approved :: MIT License`; `License-File: LICENSE`. |
| `typing-inspection` | `0.4.5` | `pydantic` | `License-Expression: MIT` | `License-File: LICENSE`. |
| `typing_extensions` | `4.16.0` | `pydantic`, `pydantic-core`, `typing-inspection` *(also `mypy`)* | `License-Expression: PSF-2.0` | `License-File: LICENSE` (already present in `.venv` from `AOPS-001`; now also a runtime transitive dependency). |

## 3. Candidate / Deferred Dependencies (Not Approved for Installation Yet)

| Package | Potential Role | Kind | Target Milestone | License Status | Notes |
| --- | --- | --- | --- | --- | --- |
| `hypothesis` | Property-based / fuzz testing | OSS | M2 / M10 | **MPL-2.0** (one search summary conflicted with Apache-2.0 — **MUST** verify directly from PyPI/wheel `LICENSE` before installing!) | Keep dev-only (`[project.optional-dependencies].dev`). |
| `fastapi` + `uvicorn` | Optional HTTP API wrapper | OSS | M9 (only if justified) | Re-verify before approval | Not needed for core engine or benchmark. |
| `opentelemetry-*` | Optional tracing export | OSS | M9+ (only if justified) | Re-verify before approval | Already present globally in Py 3.14, unused by AgentOps. |
| `temporalio` | Optional live Baseline C adapter | OSS | M9 (only if justified) | MIT (`temporalio/sdk-python`) | Potential Python 3.14 Windows wheel/subinterpreter edge cases; one reason `.venv` uses Python 3.13.1 (ADR-002). |
| `langgraph` + `langgraph-checkpoint-sqlite` | Optional live Baseline C adapter | OSS | M9 (only if justified) | MIT (core & SQLite checkpointer; commercial Platform wrappers differ) | Re-verify exact package versions/licenses before M9. |

## 4. Open-Weight Models & Paid / Hosted Services

- **Open-weight models used:** None (v1 is strictly deterministic; no GPU).
- **Mandatory paid APIs / hosted services:** None ($0 required spend).

## 5. Explicitly Excluded for v1

Docker (as mandatory dev prerequisite), Redis, Kafka, Kubernetes, PostgreSQL (server), vector databases, local LLMs, `eval`-based DSLs.
