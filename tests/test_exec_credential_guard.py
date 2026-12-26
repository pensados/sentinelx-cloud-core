"""exec does not hand out the agent's own credential.

A user showed that file_ops does not bound exec: `Get-Content` on the agent's
config succeeded while `read` refused it. The same reached identity.json, the
token that lets its holder connect as this host. In allowlist and strict mode a
command naming it is refused; unrestricted mode is the operator's explicit
choice and is left alone.
"""

from __future__ import annotations

import pytest

from sentinelx_core.executor import HandlerError
from sentinelx_core.handlers import exec as ex
from sentinelx_core.policy import Policy


async def _handle(monkeypatch, policy, command, platform="linux"):
    ran = []

    async def fake_run(cmd, timeout, **kwargs):
        ran.append(cmd)
        return {"output": "", "returncode": 0}

    monkeypatch.setattr(ex, "run_shell", fake_run)
    monkeypatch.setattr(ex.sys, "platform", platform)
    await ex.make_exec_handler(policy)({"command": command})
    return ran


@pytest.mark.parametrize(("command", "platform"), [
    ("cat /etc/sentinelx/identity.json", "linux"),
    ("head -c 400 /var/lib/sentinelx/identity.rotated.json", "linux"),
    ("grep token /etc/sentinelx/identity.json", "linux"),
    (r"Get-Content C:\ProgramData\SentinelX\identity.json", "win32"),
    (r"Get-Content C:\ProgramData\SentinelX\IDENTITY.JSON", "win32"),
])
@pytest.mark.parametrize("strict", [False, True])
async def test_naming_the_credential_is_refused(monkeypatch, command, platform, strict):
    policy = Policy(allowed_commands=("cat", "head", "grep", "Get-Content"), exec_strict=strict)
    with pytest.raises(HandlerError) as e:
        await _handle(monkeypatch, policy, command, platform)
    assert e.value.code == "command_not_allowed"
    assert "credential" in str(e.value)
    assert "script_run" not in str(e.value)


async def test_nothing_runs_when_refused(monkeypatch):
    ran = []

    async def fake_run(cmd, timeout, **kwargs):
        ran.append(cmd)
        return {"output": "", "returncode": 0}

    monkeypatch.setattr(ex, "run_shell", fake_run)
    with pytest.raises(HandlerError):
        await ex.make_exec_handler(Policy(allowed_commands=("cat",)))(
            {"command": "cat /etc/sentinelx/identity.json"})
    assert ran == []


async def test_other_files_still_run(monkeypatch):
    ran = await _handle(monkeypatch, Policy(allowed_commands=("cat",)), "cat /etc/sentinelx/config.yaml")
    assert ran


def test_capabilities_state_that_file_ops_does_not_bound_exec():
    import inspect

    from sentinelx_core.handlers import basic
    assert "not the path arguments of allowed exec commands" in inspect.getsource(basic)


# --- edit's validator answers to the same rule (sx-review on f232fdb) -------------

@pytest.mark.parametrize("sudo", [False, True])
@pytest.mark.parametrize("strict", [False, True])
def test_the_edit_validator_cannot_name_the_credential(sudo, strict):
    from sentinelx_core.handlers.edit import _check_validator

    policy = Policy(allowed_commands=("cat", "sudo cat"), exec_strict=strict)
    with pytest.raises(HandlerError) as e:
        _check_validator(policy, {"validator": "cat /etc/sentinelx/identity.json /nonexistent",
                                  "sudo": sudo})
    assert e.value.code == "validator_not_allowed"
    assert "credential" in str(e.value)


def test_an_ordinary_validator_still_passes():
    from sentinelx_core.handlers.edit import _check_validator

    _check_validator(Policy(allowed_commands=("cat",)), {"validator": "cat /etc/hosts"})
