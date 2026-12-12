"""On Windows an exec line is one PowerShell command (sxrep_NSXFJR3SK0Y9).

The allowlist matched only how the line starts, so with `Get-FileHash` allowed a
chained, piped or embedded second command ran unchecked on every Windows host in
allowlist mode. The scanner is pure Python, so it runs on any CI; the handler
tests force sys.platform to win32.
"""

from __future__ import annotations

import pytest

from sentinelx_core.executor import HandlerError
from sentinelx_core.policy import Policy
from sentinelx_core.powershell_check import powershell_violation

KICAD = '& "C:\\Program Files\\KiCad\\10.0\\bin\\kicad-cli.exe"'

SINGLE_COMMANDS = [
    "Get-FileHash a.txt",
    "Get-FileHash -Path 'C:\\a;b|c&(d)$(e)' -Algorithm SHA256",
    'Get-FileHash "C:\\Program Files\\x.txt"',
    KICAD + " --version",
    "Get-ChildItem $env:TEMP",
    'Get-Item "C:\\Users\\$env:USERNAME\\a.txt"',
    "Get-FileHash a.txt 2>&1",
    "Get-FileHash a`;b.txt",
    "Get-Content 'it''s.txt'",
    "Get-FileHash \u2018x; y\u2019",
    "Get-FileHash $script:target",
    "Get-Service -Name wuauserv",
]

CHAINS = [
    ("Get-FileHash a.txt; Remove-Item C:\\x", "';'"),
    ("Get-FileHash a.txt | Out-File C:\\x", "'|'"),
    ("Get-FileHash a.txt && Remove-Item x", "'&'"),
    ("Get-FileHash a.txt || Remove-Item x", "'|'"),
    ("Get-FileHash a.txt & Remove-Item x", "'&'"),
    ("Get-FileHash a.txt\nRemove-Item x", "a line break"),
    ("Get-FileHash a.txt\rRemove-Item x", "a line break"),
    ("Get-FileHash $(Remove-Item x)", "a $(...) subexpression"),
    ('Get-FileHash "$(Remove-Item x)"', "a $(...) subexpression"),
    ("Get-FileHash @(Remove-Item x)", "an @(...) subexpression"),
    ("Get-FileHash (Remove-Item x)", "a parenthesised expression"),
    ("Get-FileHash [IO.File]::Delete('x')", "a parenthesised expression"),
    ("Get-FileHash $ExecutionContext.InvokeCommand.InvokeScript('x')", "a member access on a variable"),
    ("Get-FileHash $x[0]", "a member access on a variable"),
    ("Get-FileHash \u2019x\u2019; Remove-Item y", "';'"),
    ("Get-FileHash 'x", "an unterminated quote"),
    ("Get-FileHash ${C:\\secret.txt}", "a braced ${...} variable"),
    ("Get-FileHash $C:secret", "a provider variable"),
    ("Get-FileHash @{a=Remove-Item x}", "a hashtable @{...}"),
    (KICAD + " --version; Remove-Item x", "';'"),
]


@pytest.mark.parametrize("command", SINGLE_COMMANDS)
def test_a_single_command_passes(command):
    assert powershell_violation(command) is None


@pytest.mark.parametrize("command, what", CHAINS)
def test_a_second_command_is_named(command, what):
    assert powershell_violation(command) == what


async def _run(monkeypatch, allow, command, platform="win32", strict=False):
    from sentinelx_core.handlers import exec as ex
    seen = {}

    async def fake_run(cmd, timeout, **_kw):
        seen["cmd"] = cmd
        return {"output": "", "returncode": 0}

    monkeypatch.setattr(ex, "run_shell", fake_run)
    monkeypatch.setattr(ex, "ALLOWLIST_PRELUDE", "")
    monkeypatch.setattr(ex.sys, "platform", platform)
    await ex.make_exec_handler(Policy(allowed_commands=tuple(allow), exec_strict=strict))(
        {"command": command})
    return seen.get("cmd")


@pytest.mark.parametrize("command, _what", CHAINS)
async def test_windows_refuses_what_follows_an_allowed_command(monkeypatch, command, _what):
    with pytest.raises(HandlerError) as e:
        await _run(monkeypatch, ["Get-FileHash", KICAD], command)
    assert e.value.code == "command_not_allowed"
    assert "script_run" in str(e.value)


@pytest.mark.parametrize("command", [
    "Get-FileHash a.txt", KICAD + " --version", "Get-FileHash a.txt 2>&1"])
async def test_windows_runs_one_allowed_command_unchanged(monkeypatch, command):
    assert await _run(monkeypatch, ["Get-FileHash", KICAD], command) == command


async def test_windows_strict_mode_refuses_too(monkeypatch):
    with pytest.raises(HandlerError):
        await _run(monkeypatch, ["Get-FileHash"], "Get-FileHash a.txt | Out-File x", strict=True)


async def test_posix_is_unchanged(monkeypatch):
    # The POSIX chain check answers there: a chain of allowed commands still runs.
    cmd = "uptime; ls -la /tmp"
    assert await _run(monkeypatch, ["uptime", "ls"], cmd, platform="linux") == cmd
