"""Regression for #80646: the ``agent_context`` handed to memory providers follows the platform
(``cron`` / ``subagent`` skip writes per the ``MemoryProvider.initialize`` contract) instead of a
hardcoded ``"primary"`` that let cron turns land in stores configured to skip them.
"""

import json
from types import SimpleNamespace

import pytest

from agent.agent_init import _GATEWAY_IDENTITY_PARAMS, _memory_provider_init_kwargs


def _fake_agent():
    """The attribute surface ``_memory_provider_init_kwargs`` reads."""
    return SimpleNamespace(
        session_id="sess-80646", _session_db=None, _emit_warning=None, _emit_status=None,
        session_cwd=None, **{f"_{name}": None for name in _GATEWAY_IDENTITY_PARAMS},
    )


@pytest.mark.parametrize(
    ("platform", "expected"),
    [("cron", "cron"), ("subagent", "subagent"), ("telegram", "primary"), (None, "primary")],
)
def test_agent_context_follows_the_platform(platform, expected):
    assert _memory_provider_init_kwargs(_fake_agent(), platform)["agent_context"] == expected


def test_whatsapp_memory_user_reuses_linked_id(tmp_path, monkeypatch):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    session = tmp_path / "whatsapp" / "session"
    session.mkdir(parents=True)
    phone, lid = "15551234567", "100000000012345"
    (session / f"lid-mapping-{phone}.json").write_text(json.dumps(lid))
    reverse = session / f"lid-mapping-{lid}_reverse.json"
    reverse.write_text(json.dumps(phone))
    agent = _fake_agent()
    agent._user_id = f"{phone}@s.whatsapp.net"
    assert _memory_provider_init_kwargs(agent, "whatsapp")["user_id"] == f"{lid}@lid"
    assert _memory_provider_init_kwargs(agent, "telegram")["user_id"] == agent._user_id
    reverse.write_text(json.dumps("15550000000"))
    assert _memory_provider_init_kwargs(agent, "whatsapp")["user_id"] == agent._user_id


def test_cron_session_disables_supermemory_writes(tmp_path, monkeypatch):
    """Through the real bundled provider: the scheduler's kwargs must switch writes off,
    an interactive session's must leave them on (empty hermes_home → config defaults)."""
    from plugins.memory.supermemory import SupermemoryMemoryProvider

    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    monkeypatch.delenv("SUPERMEMORY_API_KEY", raising=False)
    by_platform = {}
    for platform in ("cron", "cli"):
        provider = SupermemoryMemoryProvider()
        provider.initialize(**_memory_provider_init_kwargs(_fake_agent(), platform))
        by_platform[platform] = provider._write_enabled
    assert by_platform == {"cron": False, "cli": True}
