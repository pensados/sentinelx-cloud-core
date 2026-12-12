"""What a Windows exec line may contain: one PowerShell command.

exec checks allowed_commands against how the line STARTS. On POSIX the chain
check (segment_check.unauthorised_chain) then makes every command in the line
answer for itself. Windows had no such check: with `Get-FileHash` allowed,
`Get-FileHash a.txt; Remove-Item C:\\x`, `Get-FileHash a.txt | Out-File C:\\x`,
`Get-FileHash $(Remove-Item x)` and a second line all ran unchecked, the same
class as GHSA-r2h3-76g7-m95x (sxrep_NSXFJR3SK0Y9).

PowerShell's grammar is not modelled. A line may hold exactly one command, so
anything that would start another statement or evaluate code inside the
arguments is refused, wherever it is not literal text:

- statement and pipeline separators: ; | && || and a line break;
- & anywhere but a leading call operator (`& "C:\\path\\tool.exe" ...`) or a
  stream redirection such as 2>&1;
- ( ...), @( ...) and @{ ...}, which PowerShell evaluates as arguments (a
  hashtable's values are statements);
- $( ...), evaluated even inside double quotes;
- member access or indexing on a variable ($x.Method(), $x[...]);
- ${...} and provider-qualified variables such as $C:name, which read files.

Single-quoted text is literal (two quotes are one quote), a backtick makes the
next character literal outside single quotes, and PowerShell's typographic
quotes count as quotes, as PowerShell itself treats them.
"""

from __future__ import annotations

_SINGLE = "'\u2018\u2019\u201a\u201b"
_DOUBLE = '"\u201c\u201d\u201e'
_NAME = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:?^$")
# Scope and env qualifiers ($env:TEMP, $script:x); any other `name:` is a
# provider drive ($C:file, $function:f) that reads or runs something.
_SCOPES = frozenset({"env", "global", "local", "script", "private", "using", "variable"})


def powershell_violation(command: str) -> str | None:
    """The first construct that would run more than one command, or None."""
    s = command.strip()
    for ch, what in (("\n", "a line break"), ("\r", "a line break"), ("\x00", "a NUL byte")):
        if ch in s:
            return what
    n = len(s)
    i = 1 if s.startswith("&") and not s.startswith("&&") else 0
    quote: str | None = None  # "single" or "double"
    while i < n:
        c = s[i]
        if quote == "single":
            if c in _SINGLE:
                if i + 1 < n and s[i + 1] in _SINGLE:
                    i += 2
                    continue
                quote = None
            i += 1
            continue
        if c == "`":
            i += 2
            continue
        if quote == "double":
            if c in _DOUBLE:
                if i + 1 < n and s[i + 1] in _DOUBLE:
                    i += 2
                    continue
                quote = None
            elif c == "$" and i + 1 < n and s[i + 1] == "(":
                return "a $(...) subexpression"
            i += 1
            continue
        if c in _SINGLE:
            quote = "single"
        elif c in _DOUBLE:
            quote = "double"
        elif c == ";":
            return "';'"
        elif c == "|":
            return "'|'"
        elif c == "&":
            # 2>&1, *>&1: a redirection into another stream, not a command.
            if not (i > 0 and s[i - 1] == ">" and i + 1 < n and s[i + 1].isdigit()):
                return "'&'"
        elif c == "(":
            return "a parenthesised expression"
        elif c == "@" and i + 1 < n and s[i + 1] == "(":
            return "an @(...) subexpression"
        elif c == "@" and i + 1 < n and s[i + 1] == "{":
            return "a hashtable @{...}"
        elif c == "$":
            j = i + 1
            if j < n and s[j] == "(":
                return "a $(...) subexpression"
            if j < n and s[j] == "{":
                return "a braced ${...} variable"
            start = j
            while j < n and s[j] in _NAME:
                j += 1
            name = s[start:j]
            if ":" in name and name.split(":", 1)[0].lower() not in _SCOPES:
                return "a provider variable"
            if j < n and s[j] in ".[":
                return "a member access on a variable"
            i = j
            continue
        i += 1
    if quote:
        return "an unterminated quote"
    return None
