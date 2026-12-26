"""exec handler: run a whitelisted command via bash -lc.

Allowlist comes from policy (loaded from /etc/sentinelx/config.yaml). Empty
allowlist = deny-all. Match is by prefix, identical to legacy SentinelX 0.3.5.

When a command is rejected, the handler tries to produce a HELPFUL error
rather than a blunt one. The goal: an LLM caller, on reading the message,
should know exactly what to do next — either pick a different op (e.g.
script_run for multi-line) or stop trying entirely.
"""

from __future__ import annotations

import sys
from typing import Any

from sentinelx_core import platform_guidance as _pg
from sentinelx_core.executor import HandlerError
from sentinelx_core.executor_engine import run_shell
from sentinelx_core.jobs import BACKGROUND_TIMEOUT_MAX
from sentinelx_core.policy import Policy
from sentinelx_core.powershell_check import powershell_violation
from sentinelx_core.segment_check import (
    UnparseableCommand,
    control_character,
    file_redirection,
    has_substitution,
    unauthorised_chain,
    unauthorised_segment,
)
from sentinelx_core.segment_check import first_word as first_word_of

# bash control-flow keywords. When a command starts with one of these,
# "first word" doesn't identify the program being run — it identifies a
# language construct. The user almost certainly meant a multi-statement
# script, which belongs in script_run, not exec.
_BASH_KEYWORDS = frozenset({
    "for", "while", "until", "if", "case", "select", "function",
    "do", "done", "then", "else", "elif", "fi", "esac",
    "{", "(",
})

# Tokens that signal a multi-statement / piped / redirected command. The
# `exec` op runs everything through `bash -lc`, so technically these all
# work, but they almost never represent the LLM's intent — and they
# obscure what should have been in the allowlist. Recommend script_run
# when we see them.
_SHELL_COMPOUND_TOKENS = ("|", "&&", "||", ";", ">", "<")


def _classify_rejection(command: str) -> tuple[str, str]:
    """Decide WHY a command was rejected, and return a helpful message.

    Returns:
        (problem_summary, suggestion) — both human-readable strings.
        problem_summary is short (under 60 chars), goes in the error code
        message. suggestion is longer, goes in details.

    The classification cases (in priority order):

      1. Multi-line input.
         The agent's exec is single-line by design. Multi-line = script.

      2. Starts with a bash keyword (for/while/if/case/etc).
         "first word" is misleading. Suggest script_run.

      3. Contains shell compound tokens (| && ; etc).
         Pipelines/chains usually mean "I have a workflow"; script_run
         makes that explicit.

      4. Bare command not in allowlist.
         The plain case — operator needs to add this prefix to the
         allowlist if it's safe and routine.
    """
    if "\n" in command:
        return (
            "multi-line input",
            "exec runs single-line commands only. For multi-statement "
            "scripts (with newlines, loops, or local variables), use "
            "script_run with interpreter='bash' or 'python3'. It accepts "
            "the full script as one payload and runs it via a temp file.",
        )

    stripped = command.lstrip()
    first_word = stripped.split(maxsplit=1)[0] if stripped else ""

    if first_word in _BASH_KEYWORDS:
        return (
            f"starts with bash keyword '{first_word}'",
            f"'{first_word}' is a bash control-flow keyword, not a "
            "command. exec was designed for single binaries with their "
            "args (like 'systemctl status nginx'). For loops, "
            "conditionals, or any script-like logic, use script_run "
            "with interpreter='bash'.",
        )

    for token in _SHELL_COMPOUND_TOKENS:
        if token in command:
            return (
                f"contains shell operator '{token}'",
                f"the operator '{token}' is part of a shell pipeline or "
                "redirection. exec's allowlist matches command PREFIXES "
                "(e.g. 'ls', 'systemctl status'); a pipeline is several "
                "commands chained together and won't match any single "
                "prefix. For chained commands, use script_run with "
                "interpreter='bash' — you can pipe and redirect freely "
                "inside the script body.",
            )

    # Bare command, just not in the allowlist.
    return (
        f"command not in allowlist: {first_word}",
        f"the prefix '{first_word}' isn't in the agent's allowed_commands. "
        "If it's safe and routine, you can add it with the operator's "
        f"approval, in three steps: (1) {_pg.config_edit_step()}, "
        f"inserting a new line '  - {first_word}' under the "
        "'allowed_commands:' list (anchor on an existing '  - ...' entry so "
        f"the YAML stays valid); (2) {_pg.reload_agent()}; (3) confirm with "
        f"the capabilities op that '{first_word}' now appears in "
        "allowed_commands. For a one-off that leaves the policy unchanged, "
        "use script_run instead.",
    )


# The agent's own credential. identity.json (and the rotated copy) hold the token
# that lets anyone who has it connect as this host: receive the operations meant
# for it, secret-link values included, and answer them. The agent must be able to
# read the file, and exec runs as the agent's user, so file permissions cannot
# keep it out of a command's reach: `cat /etc/sentinelx/identity.json` (Linux, a
# default-allowlisted reader) or `Get-Content ...\identity.json` (Windows,
# LocalSystem) returned it to the client. Refused by name in allowlist and strict
# mode. Like the rest of the allowlist this is a guardrail against a mistaken or
# misled assistant, not a sandbox: a deliberate glob still gets past it, and
# unrestricted mode and script_run are not covered (THREAT_MODEL 4.1).
CREDENTIAL_FILE_NAMES = ("identity.json", "identity.rotated.json")


def names_agent_credential(command: str) -> str | None:
    """The credential file name this command mentions, or None. Case-insensitive:
    Windows paths are."""
    low = command.lower()
    for name in CREDENTIAL_FILE_NAMES:
        if name in low:
            return name
    return None


# Allowlist mode runs the chain after this prelude (0.23.41). The chain check can't
# model every way bash changes its own state: Jan found assignment words, for/read
# targets and printf -v (sxrep_NBEA83P4PV36), and any of them could point an allowed
# command name at another binary. So before the chain starts, PATH loses its empty
# and relative entries, and the variables that decide what runs become read-only:
# PATH, IFS, PS4, BASH_ENV, ENV, CDPATH and every exported variable (HOME, LESSOPEN,
# ...) except those bash maintains itself. Programs still get the normal environment;
# readonly isn't inherited. Pure bash: tr or grep would themselves resolve via PATH.
# The allowlist is a guardrail against mistakes, not a sandbox: this closes the
# variable class, not every possible shell escape (see README, "exec_mode").
ALLOWLIST_PRELUDE = (
    '__sx_p=; IFS=: read -ra __sx_a <<< "$PATH"; '
    'for __sx_d in "${__sx_a[@]}"; do case $__sx_d in /*) __sx_p="${__sx_p:+$__sx_p:}$__sx_d";; esac; done; '
    'PATH=$__sx_p; unset __sx_p __sx_a __sx_d; '
    'for __sx_v in $(compgen -e 2>/dev/null); do '
    'case $__sx_v in PWD|OLDPWD|SHLVL|_) ;; *) readonly "$__sx_v";; esac; done; '
    'unset __sx_v; readonly PATH IFS PS4 BASH_ENV ENV CDPATH; '
)


def make_exec_handler(policy: Policy):
    """Return an async handler bound to the given policy."""

    async def handle_exec(payload: dict[str, Any]) -> dict[str, Any]:
        command = payload.get("command")
        timeout = float(payload.get("timeout", policy.exec_timeout_default))

        if not command or not isinstance(command, str):
            raise HandlerError("invalid_payload", "missing or non-string 'command'")

        # Background ops get a higher wall-clock ceiling (the whole point of
        # running detached); interactive exec stays bounded by policy.
        if payload.get("background"):
            ceiling = max(policy.exec_timeout_max, BACKGROUND_TIMEOUT_MAX)
        else:
            ceiling = policy.exec_timeout_max
        timeout = min(timeout, ceiling)

        # exec_mode: unrestricted -- the operator's choice for a trusted host: any
        # command line runs under the agent's identity, like script_run. The
        # boundary is the OS (the agent's user, sudoers, file permissions) and
        # the audit log, not allowed_commands.
        if policy.effective_exec_mode == "unrestricted":
            return await run_shell(command, timeout=timeout)

        credential = names_agent_credential(command)
        if credential is not None:
            raise HandlerError(
                "command_not_allowed",
                f"this command names {credential}, the agent's own credential. "
                "exec does not touch it on this host: the token inside lets "
                "anyone who has it act as this host.",
                details={"command": command, "protected_file": credential},
            )

        # Deny-all is deny-all. With an empty allowed_commands under allowlist or
        # strict mode, no exec command runs -- not even a chain built only of the
        # segments the checks below exempt (cd, no-op builtins, read-only
        # filters). Without this, `cd /etc && cat passwd` passed an empty
        # allowlist because every segment was a concession (sxrep_CY0WMZK7W01F).
        if not policy.allowed_commands:
            raise HandlerError(
                "command_not_allowed",
                "allowed_commands is empty for this host, so exec is deny-all and "
                "runs no command. Add the commands this host should permit to "
                "allowed_commands in the config and reload the agent, or use "
                "script_run for a one-off that leaves the policy unchanged.",
                details={"command": command, "allowed_commands": []},
            )

        # Strict mode first: the prefix check below asks what the command
        # STARTS with, which is exactly the question that let `allowed; id`
        # through. When the operator has asked for it, every segment answers
        # for itself.
        if policy.exec_strict:
            # Checked and executed must be the same string: trim it here, once.
            # A trailing newline is harmless, but an inner one would split it.
            command = command.strip()
            control = control_character(command)
            if control is not None:
                raise HandlerError(
                    "command_not_allowed",
                    f"exec_strict is on for this host, and this command contains "
                    f"a control character ({control}). The shell treats a newline "
                    f"as a separator, so an allowed command followed by one would "
                    f"run whatever comes next without being checked. Send one "
                    f"command per call, or use script_run for a multi-line script.",
                    details={"command": command, "control_character": control},
                )
            substitution = has_substitution(command)
            if substitution is not None:
                raise HandlerError(
                    "command_not_allowed",
                    f"exec_strict is on for this host, and this command uses "
                    f"{substitution} command substitution. The allowlist matches "
                    f"command prefixes and cannot say anything about what runs "
                    f"inside a substitution, so strict mode refuses it rather "
                    f"than answer 'checked' to a question it did not ask. Use "
                    f"script_run for anything that needs one.",
                    details={"command": command, "substitution": substitution},
                )

            redirection = file_redirection(command)
            if redirection is not None:
                raise HandlerError(
                    "command_not_allowed",
                    f"exec_strict is on for this host, and this command redirects "
                    f"to or from a file ({redirection!r}). The allowlist says which "
                    f"commands may run, not which files they may write or read, so "
                    f"strict mode only allows /dev/null, 2>&1-style descriptor "
                    f"copies and heredocs. Use edit or read for files, or "
                    f"script_run for a workflow.",
                    details={"command": command, "redirection": redirection},
                )

            offending = unauthorised_segment(policy, command)
            if offending is not None:
                raise HandlerError(
                    "command_not_allowed",
                    f"exec_strict is on for this host, and the segment "
                    f"{offending!r} is not covered by allowed_commands. Every "
                    f"part of a chained command is checked, not just the first "
                    f"-- otherwise an allowed prefix followed by ';' would run "
                    f"anything. Add that segment's prefix to allowed_commands "
                    f"if it is safe and routine, or use script_run, which is "
                    f"the explicit path for a workflow.",
                    details={
                        "command": command,
                        "offending_segment": offending,
                        "allowed_commands": list(policy.allowed_commands),
                    },
                )

        # On POSIX every segment, the first included, is checked on its own: by
        # the chain check below, or by the strict check above. Checking the whole
        # string here as well refused `uptime; ls` because the ';' touches
        # `uptime`, before the chain check could look (0.23.28). Windows has no
        # segment check (exec runs PowerShell), so there the whole string still
        # answers, and `ls;rm x` stays refused.
        if sys.platform == "win32" and not policy.is_command_allowed(command):
            problem, suggestion = _classify_rejection(command)
            raise HandlerError(
                "command_not_allowed",
                f"{problem}. {suggestion}",
                details={
                    "command": command,
                    "problem": problem,
                    "allowed_commands": list(policy.allowed_commands),
                },
            )

        # On Windows the line must be ONE PowerShell command: the check above only
        # looked at how it starts, so `allowed; Remove-Item x`, `allowed | ...`,
        # `allowed $(...)` and a second line ran unchecked (sxrep_NSXFJR3SK0Y9,
        # the GHSA-r2h3-76g7-m95x class). Applies in strict mode too.
        if sys.platform == "win32":
            violation = powershell_violation(command)
            if violation is not None:
                raise HandlerError(
                    "command_not_allowed",
                    f"On Windows, exec runs a single PowerShell command, and this line "
                    f"contains {violation}, which would run or evaluate more than the "
                    f"allowed command, so it was not run. Send one command per call, "
                    f"or use script_run for a pipeline or several steps.",
                    details={"command": command, "problem": violation,
                             "allowed_commands": list(policy.allowed_commands)},
                )

        # Every command in a chain answers for itself, not only what the string
        # starts with: `allowed; id`, `allowed $(id)` and an allowed command
        # followed by a newline used to run the rest unchecked
        # (GHSA-r2h3-76g7-m95x). exec_strict already did this and more; this is
        # the default. POSIX only: on Windows exec runs PowerShell, whose grammar
        # this check does not model.
        if not policy.exec_strict and sys.platform != "win32":
            try:
                offending = unauthorised_chain(policy, command)
            except UnparseableCommand as exc:
                raise HandlerError(
                    "command_not_allowed",
                    f"This command couldn't be checked safely ({exc}), so it was "
                    f"not run. Send a simpler command, or use script_run for a "
                    f"multi-step workflow.",
                    details={"command": command, "reason": str(exc)},
                )
            if offending is not None:
                word = first_word_of(offending)
                raise HandlerError(
                    "command_not_allowed",
                    f"`{word}` (in {offending!r}) is not in allowed_commands for "
                    f"this host. Every command in a chain is checked: after ; && "
                    f"|| | & or a new line, and inside $(...). If it's safe and "
                    f"routine, it can be added with the operator's approval, in "
                    f"three steps: (1) {_pg.config_edit_step()}, inserting a new "
                    f"line '  - {word}' under the 'allowed_commands:' list; "
                    f"(2) {_pg.reload_agent()}; (3) confirm with the capabilities "
                    f"op that '{word}' now appears in allowed_commands. For a "
                    f"one-off that leaves the policy unchanged, use script_run.",
                    details={
                        "command": command,
                        "offending_segment": offending,
                        "missing_command": word,
                        "allowed_commands": list(policy.allowed_commands),
                    },
                )

        if sys.platform != "win32":
            command = ALLOWLIST_PRELUDE + command
        # clean_startup: no login shell, no BASH_ENV/ENV, no exported functions. The
        # prelude can only constrain what runs after it; startup files ran first.
        return await run_shell(command, timeout=timeout, clean_startup=True)

    return handle_exec

