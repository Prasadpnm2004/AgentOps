"""Packaging hygiene, Markdown link integrity, and quickstart example tests."""

from __future__ import annotations

import ast
import re
import subprocess
import sys
import tomllib
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
_MARKDOWN_LINK_RE = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")


def test_quickstart_lost_ack_example_runs_cleanly(tmp_path: Path) -> None:
    """Run examples/quickstart_lost_ack.py in a clean cwd and verify output and imports."""
    example_path = _REPO_ROOT / "examples" / "quickstart_lost_ack.py"
    assert example_path.exists()
    assert b"\r\n" not in example_path.read_bytes()

    proc = subprocess.run(
        [sys.executable, str(example_path)],
        cwd=tmp_path,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr!r}\nstdout={proc.stdout!r}"
    assert "final_state=VERIFIED" in proc.stdout
    assert "attempts=1" in proc.stdout
    assert "chain_valid=True" in proc.stdout

    reverify_match = re.search(r"reverify_count=(\d+)", proc.stdout)
    assert reverify_match is not None and int(reverify_match.group(1)) >= 1

    # Zero leftover SQLite files in cwd or repo root.
    assert list(tmp_path.glob("*.db*")) == []
    assert list(_REPO_ROOT.glob("*.db*")) == []

    # Verify example relies only on stdlib + public agentops packages without private _conn access.
    src_text = example_path.read_text(encoding="utf-8")
    assert "._conn" not in src_text
    tree = ast.parse(src_text)
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.module and node.module.startswith("agentops"):
            parts = node.module.split(".")
            assert len(parts) == 2, f"Expected top-level public package import, got {node.module}"
            assert parts[1] != "benchmark"


def test_markdown_relative_links_and_privacy() -> None:
    """Ensure README.md and docs/13_REPRODUCIBILITY_GUIDE.md have valid links and no PII."""
    docs_to_check = (
        _REPO_ROOT / "README.md",
        _REPO_ROOT / "docs" / "13_REPRODUCIBILITY_GUIDE.md",
        _REPO_ROOT / "examples" / "quickstart_lost_ack.py",
    )
    forbidden_substrings = (
        "c:\\users\\",
        "c:/users/",
        "@gmail.com",
        "@yahoo.com",
        "@outlook.com",
    )

    for doc_path in docs_to_check:
        assert doc_path.exists()
        raw = doc_path.read_bytes()
        assert b"\r\n" not in raw, f"Expected pure LF in {doc_path}"
        text = raw.decode("utf-8")
        lowered = text.lower()
        for bad in forbidden_substrings:
            assert bad not in lowered, f"Forbidden personal reference {bad!r} in {doc_path}"

        if doc_path.suffix != ".md":
            continue

        for target in _MARKDOWN_LINK_RE.findall(text):
            cleaned = target.strip().strip("`")
            if cleaned.startswith(("http://", "https://", "mailto:", "#")):
                continue
            rel_path = cleaned.split("#", 1)[0]
            if not rel_path:
                continue
            resolved = (doc_path.parent / rel_path).resolve()
            assert resolved.exists(), f"Broken link {target!r} in {doc_path} -> {resolved}"


def test_pyproject_wheel_packaging_contract() -> None:
    """Statically verify pyproject.toml wheel inclusion rules and src/agentops package tree."""
    pyproject_path = _REPO_ROOT / "pyproject.toml"
    with pyproject_path.open("rb") as handle:
        data = tomllib.load(handle)

    assert data["build-system"]["build-backend"] == "hatchling.build"
    assert data["project"]["name"] == "agentops"
    assert data["project"]["version"] == "0.1.0.dev0"
    assert data["project"]["dependencies"] == ["pydantic>=2.12,<3"]
    assert data["tool"]["hatch"]["build"]["targets"]["wheel"]["packages"] == ["src/agentops"]

    pkg_root = _REPO_ROOT / "src" / "agentops"
    assert (pkg_root / "__init__.py").is_file()
    assert (pkg_root / "py.typed").is_file()

    expected_subpackages = {
        "contracts",
        "predicates",
        "execution",
        "verification",
        "ledger",
        "recovery",
        "simulator",
        "benchmark",
    }
    actual_dirs = {p.name for p in pkg_root.iterdir() if p.is_dir() and p.name != "__pycache__"}
    assert actual_dirs == expected_subpackages
    for sub in expected_subpackages:
        assert (pkg_root / sub / "__init__.py").is_file()

    # Ensure zero non-package DB or secret files inside src/agentops.
    assert list(pkg_root.rglob("*.db*")) == []
    assert list(pkg_root.rglob(".env*")) == []
