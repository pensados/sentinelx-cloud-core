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
- ${...} and provider-qualified variables such as $C:name, which read files,
  also inside double quotes;
- a block comment <# ... #>: PowerShell skips it, quotes and all, so a quote
  inside it would make this scanner misread what follows (sx-review on 14064be);
- the stop-parsing token --%, after which PowerShell stops honouring quotes;
- a word that starts with :name (a loop label to PowerShell 5.1), after which
  quotes are not quotes either;
- member access on a quoted string, a type ([x]::y) or a script block ({x}.y).

The rules for the last items came from running this scanner against
PowerShell 5.1's own parser on random lines (see CHANGELOG 0.23.62).

Single-quoted text is literal (two quotes are one quote), a backtick makes the
next character literal outside single quotes, and PowerShell's typographic
quotes count as quotes, as PowerShell itself treats them.
"""

from __future__ import annotations

import unicodedata

_SINGLE = "'\u2018\u2019\u201a\u201b"
_DOUBLE = '"\u201c\u201d\u201e'
_NAME = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_:?")
# $$, $? and $^ are whole names; a second $ starts a new variable ($env:A$C:x).
_SPECIAL = "$?^"
# What PowerShell 5.1's tokenizer treats as blank between words, measured on
# Windows 11. Not str.isspace(): Python also counts U+001C-U+001F, which to
# PowerShell are name characters (sx-review on a228133), so a word boundary
# found with isspace() could end a word that PowerShell keeps going.
_PS_SPACE = frozenset(
    "\t\v\f \x85\xa0\u1680\u2028\u2029\u202f\u205f\u3000"
    + "".join(chr(c) for c in range(0x2000, 0x200B))
)
# PowerShell takes the en dash, em dash and horizontal bar as a hyphen too.
_DASHES = "-\u2013\u2014\u2015"
# Characters that, before a ':', make it part of a word (-Path:x, C:\x, a::b).
_WORD = "_-.\\/:`"
# Scope and env qualifiers ($env:TEMP, $script:x); any other `name:` is a
# provider drive ($C:file, $function:f) that reads or runs something.
_SCOPES = frozenset({"env", "global", "local", "script", "private", "using", "variable"})


def _variable_problem(s: str, j: int) -> tuple[str | None, int, str]:
    """Check the variable reference whose name starts at s[j] (just after `$`).

    Returns (problem, index after the name, name).
    """
    n = len(s)
    if j < n and s[j] == "{":
        return "a braced ${...} variable", j, ""
    start = j
    if j < n and s[j] in _SPECIAL:
        return None, j + 1, s[j]
    while j < n and s[j] in _NAME:
        j += 1
    name = s[start:j]
    # One scope qualifier at most: $using:x: or $script:C:x is a drive again.
    if ":" in name and (name.split(":", 1)[0].lower() not in _SCOPES or name.count(":") > 1):
        return "a provider variable", j, name
    return None, j, name


def _in_parameter_word(s: str, i: int) -> bool:
    """Whether the word before s[i] (back to the last blank) may hold a -name."""
    j = i
    while j > 0 and s[j - 1] not in _PS_SPACE:
        j -= 1
    word = s[j:i]
    # Any dash with something after it: what may start a parameter name is
    # wider than str.isalpha() (-?, and letters .NET and Python classify
    # differently, such as U+1885), so do not try to tell.
    return any(word[k] in _DASHES for k in range(len(word) - 1))


def _member_after(s: str, i: int) -> bool:
    """Whether s[i:] starts a member access or index: . [ or ::"""
    return i < len(s) and (s[i] in ".[" or s.startswith("::", i))


def powershell_violation(command: str) -> str | None:
    """The first construct that would run more than one command, or None."""
    for ch, what in (("\n", "a line break"), ("\r", "a line break"), ("\x00", "a NUL byte")):
        if ch in command:
            return what
    # Any other control character (C0, DEL, C1) but tab: none belongs in one
    # command line, and where PowerShell and this scanner disagree about them
    # is where a check like this breaks.
    for ch in command:
        if ch != "\t" and unicodedata.category(ch) == "Cc":
            return f"a control character (U+{ord(ch):04X})"
    s = command.strip()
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
                if _member_after(s, i + 1):
                    return "a member access on a quoted string"
            i += 1
            continue
        if c == "`":
            # Inside a -parameter name PowerShell 5.1 keeps the backtick as part
            # of the name and does not escape what follows: -x`;y is two
            # statements. Refuse it in any word that holds a -name.
            if quote is None and _in_parameter_word(s, i):
                return "a backtick in a -parameter name"
            i += 2
            continue
        if quote == "double":
            if c in _DOUBLE:
                if i + 1 < n and s[i + 1] in _DOUBLE:
                    i += 2
                    continue
                quote = None
                if _member_after(s, i + 1):
                    return "a member access on a quoted string"
            elif c == "$" and i + 1 < n and s[i + 1] == "(":
                return "a $(...) subexpression"
            elif c == "$":
                problem, i, _name = _variable_problem(s, i + 1)
                if problem:
                    return problem
                continue
            i += 1
            continue
        if c in _SINGLE:
            quote = "single"
        elif c in _DOUBLE:
            quote = "double"
        elif c == "<" and i + 1 < n and s[i + 1] == "#":
            return "a block comment <#...#>"
        elif c == "]" and _member_after(s, i + 1):
            return "a static member access"
        elif c == "}" and _member_after(s, i + 1):
            return "a member access on a script block"
        elif (c == ":" and i + 1 < n and (s[i + 1].isalnum() or s[i + 1] == "_")
              and not (s[i - 1].isalnum() or s[i - 1] in _WORD)):
            return "a label-like :name word"
        elif c in _DASHES and i + 2 < n and s[i + 1] in _DASHES and s[i + 2] == "%":
            return "the stop-parsing token --%"
        elif c == ";":
            return "';'"
        elif c == "|":
            return "'|'"
        elif c == "&":
            # 2>&1, *>&1: a redirection into another stream, not a command. It
            # must end the word: glued to it, :x'... starts a label (see below).
            if not (i > 0 and s[i - 1] == ">" and i + 1 < n and s[i + 1].isdigit()
                    and (i + 2 == n or s[i + 2] in _PS_SPACE)):
                return "'&'"
        elif c == "(":
            return "a parenthesised expression"
        elif c == "@" and i + 1 < n and s[i + 1] == "(":
            return "an @(...) subexpression"
        elif c == "@" and i + 1 < n and s[i + 1] == "{":
            return "a hashtable @{...}"
        elif c == "@" and i + 1 < n and s[i + 1] in _NAME:
            # Splatting (@args) reads a variable like $args does. A splat takes
            # no member access, so user@example.com stays a plain word.
            problem, j, _name = _variable_problem(s, i + 1)
            if problem:
                return problem
            i = j
            continue
        elif c == "$":
            j = i + 1
            if j < n and s[j] == "(":
                return "a $(...) subexpression"
            problem, j, _name = _variable_problem(s, j)
            if problem:
                return problem
            if _member_after(s, j):
                return "a member access on a variable"
            i = j
            continue
        i += 1
    if quote:
        return "an unterminated quote"
    return None
