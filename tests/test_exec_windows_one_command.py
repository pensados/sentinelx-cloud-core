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
    "Get-FileHash 'it''s a.txt'",
    "Get-FileHash 'a<#b.txt'",
    "Get-FileHash $$",
    "Test-Connection ::1",
    "Get-FileHash @params",
    "Get-FileHash user@example.com",
    "Get-FileHash a.txt 2>&1",
    "Get-FileHash a.txt 2>&1 -Algorithm MD5",
    "Get-FileHash\ta.txt",
    "Get-FileHash -Path:'C:\\a b.txt'",
    "Get-FileHash C:\\a.txt",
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
    ("Get-FileHash [IO.File]::Delete('x')", "a static member access"),
    ("Get-FileHash $ExecutionContext.InvokeCommand.InvokeScript('x')", "a member access on a variable"),
    ("Get-FileHash $x[0]", "a member access on a variable"),
    ("Get-FileHash \u2019x\u2019; Remove-Item y", "';'"),
    ("Get-FileHash 'x", "an unterminated quote"),
    ("Get-FileHash ${C:\\secret.txt}", "a braced ${...} variable"),
    ("Get-FileHash $C:secret", "a provider variable"),
    ("Get-FileHash @{a=Remove-Item x}", "a hashtable @{...}"),
    (KICAD + " --version; Remove-Item x", "';'"),
    # sx-review on 14064be: a quote inside a block comment hid what followed it.
    ("Get-FileHash a.txt <#'#>; Remove-Item -Recurse C:\\x; <#'#>", "a block comment <#...#>"),
    ("Get-FileHash a.txt <#'#> | Out-File C:\\x <#'#>", "a block comment <#...#>"),
    ("Get-FileHash <#'#> $(Remove-Item C:\\x) <#'#>", "a block comment <#...#>"),
    # After --% PowerShell stops honouring quotes, so the '|' below is real.
    ("Get-FileHash --% ' | Remove-Item x #'", "the stop-parsing token --%"),
    # Found by diffing the scanner against PowerShell 5.1's parser.
    ("Get-FileHash $env:A$C:secret", "a provider variable"),
    ('Get-FileHash "${C:\\secret.txt}"', "a braced ${...} variable"),
    ('Get-FileHash "$C:secret"', "a provider variable"),
    ("Get-FileHash ''::x", "a member access on a quoted string"),
    ('Get-FileHash "x".Length', "a member access on a quoted string"),
    ("Get-FileHash 'x'[0]", "a member access on a quoted string"),
    ("Get-FileHash [Environment]::UserName", "a static member access"),
    ("Get-FileHash $using:C:secret", "a provider variable"),
    ("Get-FileHash $script:x::Member", "a provider variable"),
    ("Get-FileHash ''@C:secret", "a provider variable"),
    # PowerShell 5.1 reads :x'... as a label: the quote is not a quote, the ';' is real.
    ("Get-FileHash :x'#0; Remove-Item x '", "a label-like :name word"),
    ("Get-FileHash {x}.Length", "a member access on a script block"),
    # In a -parameter name the backtick is part of the name, so the ';' is real.
    ("Get-FileHash -Path`;Remove-Item x", "a backtick in a -parameter name"),
    ("Get-FileHash \u2013Path`;Remove-Item x", "a backtick in a -parameter name"),
    ("Get-FileHash \u2014\u2013% ' | Remove-Item x #'", "the stop-parsing token --%"),    ("Get-FileHash a.txt 2>&1:x'#0; Remove-Item x '", "'&'"),    # sx-review on a228133: U+001F is blank to Python but a name character to
    # PowerShell, so it hid the -parameter from the backtick rule.
    ("Get-FileHash -Path\x1f`;Get-Content C:\\secret", "a control character (U+001F)"),
    ("Get-FileHash a.txt\x1c; Remove-Item x", "a control character (U+001C)"),
    ("Get-FileHash a.txt\x85; Remove-Item x", "a control character (U+0085)"),
    ("\x1fGet-FileHash a.txt", "a control character (U+001F)"),    # -? and U+1885 start a parameter name too, though str.isalpha() says no.
    ("Get-FileHash -?`;Remove-Item x", "a backtick in a -parameter name"),
    ("Get-FileHash -\u1885`;Remove-Item x", "a backtick in a -parameter name"),
]


def test_word_boundaries_are_powershells_not_pythons():
    from sentinelx_core import powershell_check as pc
    # Blank to PowerShell 5.1 (measured), and nothing else.
    assert "\x1f" not in pc._PS_SPACE and "\u200b" not in pc._PS_SPACE
    assert {" ", "\t", "\xa0", "\u3000", "\u2028"} <= pc._PS_SPACE
    # A no-break space really ends the word, so -Path does not reach the backtick.
    assert powershell_violation("Get-FileHash -Path\xa0x`y") is None
    assert powershell_violation("Get-FileHash -Path\u200b`;y") == "a backtick in a -parameter name"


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
