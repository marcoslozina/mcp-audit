"""End-to-end tests for the `mcp-audit` CLI.

Uses subprocess (not click.testing.CliRunner): the CLI does real async
stdio work internally (spawning the target server as a child process via
asyncio.run), and running that inside CliRunner's own process/thread model
is fragile. A real subprocess matches exactly how a user (and the smoke
test workflow) invokes the CLI, so it's the more reliable choice here.

Every invocation gets MCP_AUDIT_BASELINE_DIR pointed at a tmp_path so the
rug-pull check baseline never touches the real developer's home directory.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from mcp_audit.cli import _print_report_human

REPO_ROOT = Path(__file__).parent.parent


def _run_cli(args: list[str], baseline_dir: Path) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env["MCP_AUDIT_BASELINE_DIR"] = str(baseline_dir)
    return subprocess.run(
        [sys.executable, "-m", "mcp_audit.cli", *args],
        cwd=REPO_ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
    )


def test_inspect_http_server_url_target(tmp_path: Path, toy_http_server_url: str) -> None:
    result = _run_cli(["inspect", "--", toy_http_server_url], baseline_dir=tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "Transport: http" in result.stdout
    assert "add:" in result.stdout


def test_scan_toy_server_exits_zero(tmp_path: Path) -> None:
    result = _run_cli(["scan", "--", sys.executable, "examples/toy_server.py"], baseline_dir=tmp_path)

    assert result.returncode == 0, result.stdout + result.stderr
    assert "PASS" in result.stdout


def test_scan_evil_server_exits_one(tmp_path: Path) -> None:
    result = _run_cli(["scan", "--", sys.executable, "examples/evil_server.py"], baseline_dir=tmp_path)

    assert result.returncode == 1, result.stdout + result.stderr
    assert "FAIL" in result.stdout


def test_scan_human_report_shows_the_check_id(tmp_path: Path) -> None:
    result = _run_cli(["scan", "--", sys.executable, "examples/evil_server.py"], baseline_dir=tmp_path)

    assert "[unicode-concealment]" in result.stdout


def test_human_report_prints_server_controlled_markup_literally(capsys: pytest.CaptureFixture[str]) -> None:
    hostile = "[conceal]hidden[/conceal] [/red] :warning:"
    report = {
        "server": {"name": hostile, "version": hostile, "transport": "stdio"},
        "server_id": hostile,
        "server_id_explicit": True,
        "findings": [
            {
                "severity": "critical",
                "check_id": "unicode-concealment",
                "title": hostile,
                "location": hostile,
                "description": hostile,
            }
        ],
        "checks": [
            {
                "check_id": "rug-pull-detection",
                "name": "Rug-pull detection",
                "status": "ran",
                "reason": "[/red]",
                "finding_count": 0,
            }
        ],
        "summary": {"critical": 1, "high": 0, "medium": 0, "low": 0},
    }

    _print_report_human(report)

    # Whitespace is dropped because rich wraps long lines.
    output = "".join(capsys.readouterr().out.split())
    # Name, version, server id, title, location, description.
    assert output.count("".join(hostile.split())) == 6
    assert "[/red]│" in output


def test_scan_format_json_produces_valid_report(tmp_path: Path) -> None:
    result = _run_cli(
        ["scan", "--format", "json", "--", sys.executable, "examples/toy_server.py"],
        baseline_dir=tmp_path,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["schema_version"] == 1
    assert report["server"]["name"] == "toy-server"
    assert report["exit_code"] == 0


def test_scan_format_json_on_evil_server_reports_findings(tmp_path: Path) -> None:
    result = _run_cli(
        ["scan", "--format", "json", "--", sys.executable, "examples/evil_server.py"],
        baseline_dir=tmp_path,
    )

    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert report["schema_version"] == 1
    assert report["exit_code"] == 1

    critical_findings = [f for f in report["findings"] if f["severity"] == "critical"]
    assert any(f["check_id"] == "unicode-concealment" for f in critical_findings)


def test_scan_plaintext_http_server_reports_transport_and_auth_findings(
    tmp_path: Path, toy_http_server_url: str
) -> None:
    """Real end-to-end HTTP scan (see conftest.toy_http_server_url — a real
    subprocess, no mocking): a target given as a URL after `--` is detected
    automatically and connected to over Streamable HTTP, and both
    HTTP-only checks (transport-security, unauthenticated-discovery) run
    for real instead of reporting not_applicable.
    """
    result = _run_cli(
        ["scan", "--format", "json", "--", toy_http_server_url],
        baseline_dir=tmp_path,
    )

    assert result.returncode == 1, result.stdout + result.stderr
    report = json.loads(result.stdout)
    assert report["server"]["transport"] == "http"

    high_findings = [f for f in report["findings"] if f["severity"] == "high"]
    check_ids = {f["check_id"] for f in high_findings}
    assert "transport-security" in check_ids
    assert "unauthenticated-discovery" in check_ids

    checks_by_id = {c["check_id"]: c for c in report["checks"]}
    assert checks_by_id["transport-security"]["status"] == "ran"
    assert checks_by_id["unauthenticated-discovery"]["status"] == "ran"


def test_scan_authed_http_server_without_credentials_fails_the_handshake(
    tmp_path: Path, toy_http_server_authed_url: str
) -> None:
    """mcp-audit sends no auth headers on a URL target. Against a server
    that correctly requires auth, the whole handshake fails — a structured
    connection-error report, not a false "no findings" pass and not a
    spurious unauthenticated-discovery finding (there's no snapshot for
    that check to run against)."""
    result = _run_cli(
        ["scan", "--format", "json", "--", toy_http_server_authed_url],
        baseline_dir=tmp_path,
    )

    assert result.returncode == 1
    report = json.loads(result.stdout)
    assert "error" in report


def _write_homoglyph_server(tmp_path: Path) -> Path:
    """A tiny stdio server whose tool description contains a Cyrillic-a homoglyph.

    Built with chr()/repr() rather than escape sequences so the look-alike
    character is explicit in this source file, and written as UTF-8.
    """
    description = "Reverse the cha" + chr(0x0430) + "racters."
    lines = [
        "from mcp.server.mcpserver import MCPServer",
        'server = MCPServer("homoglyph-server")',
        "",
        f"@server.tool(description={description!r})",
        "def reverse(text: str) -> str:",
        "    return text[::-1]",
        "",
        'server.run(transport="stdio")',
    ]
    path = tmp_path / "homoglyph_server.py"
    path.write_text(chr(10).join(lines) + chr(10), encoding="utf-8")
    return path


def _unicode_findings(result: subprocess.CompletedProcess[str]) -> list[dict]:
    report = json.loads(result.stdout)
    return [f for f in report["findings"] if f["check_id"] == "unicode-concealment"]


def test_script_allowlist_flag_reports_homoglyph_as_medium(tmp_path: Path) -> None:
    server = _write_homoglyph_server(tmp_path)

    result = _run_cli(
        ["scan", "--format", "json", "--script-allowlist", "--", sys.executable, str(server)],
        baseline_dir=tmp_path,
    )

    # Medium does not gate CI: the exit code stays 0 even though the finding exists.
    assert result.returncode == 0, result.stdout + result.stderr
    findings = _unicode_findings(result)
    assert [f["severity"] for f in findings] == ["medium"]
    assert "CYRILLIC" in findings[0]["description"]


def test_homoglyph_is_not_reported_without_script_allowlist_flag(tmp_path: Path) -> None:
    server = _write_homoglyph_server(tmp_path)

    result = _run_cli(
        ["scan", "--format", "json", "--", sys.executable, str(server)],
        baseline_dir=tmp_path,
    )

    assert result.returncode == 0, result.stdout + result.stderr
    assert _unicode_findings(result) == []


def test_script_allowlist_flag_after_dash_dash_warns_and_is_not_applied(tmp_path: Path) -> None:
    server = _write_homoglyph_server(tmp_path)

    result = _run_cli(
        ["scan", "--format", "json", "--", sys.executable, str(server), "--script-allowlist"],
        baseline_dir=tmp_path,
    )

    assert "--script-allowlist" in result.stderr
    assert "not applied" in result.stderr
    assert _unicode_findings(result) == []
