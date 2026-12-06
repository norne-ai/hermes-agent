import json

import pytest

from docker.norne_hindsight_bank_routing import shared_bank_id


@pytest.mark.parametrize(
    ("platform", "sender", "chat", "kind", "expected"),
    [
        ("cron", "", "", "", "family"),
        ("api_server", "", "", "", None),
        ("whatsapp", "15550000001@s.whatsapp.net", "111111111111111@lid", "dm", "family"),
        ("whatsapp", "15550000002@s.whatsapp.net", "15550000002@s.whatsapp.net", "dm", "family"),
        ("whatsapp", "111111111111111@lid", "12345@g.us", "group", "family"),
        ("whatsapp", "15550000002@s.whatsapp.net", "12345@g.us", "group", "family"),
        ("whatsapp", "15550000003@s.whatsapp.net", "12345@g.us", "group", None),
        ("whatsapp", "15550000001@s.whatsapp.net", "45678@g.us", "group", None),
        ("whatsapp", "15550000001@s.whatsapp.net", "15550000002@s.whatsapp.net", "dm", None),
    ],
)
def test_shared_bank_routes(tmp_path, monkeypatch, platform, sender, chat, kind, expected):
    monkeypatch.setenv("HERMES_HOME", str(tmp_path))
    session = tmp_path / "whatsapp" / "session"
    session.mkdir(parents=True)
    (session / "lid-mapping-15550000001.json").write_text(json.dumps("111111111111111"))
    (session / "lid-mapping-111111111111111_reverse.json").write_text(json.dumps("15550000001"))
    cfg = {
        "shared_bank": {
            "bank_id": "family",
            "cron": True,
            "whatsapp_users": ["15550000001", "15550000002"],
            "whatsapp_groups": ["12345@g.us"],
        },
    }
    assert shared_bank_id(cfg, platform=platform, user_id=sender, chat_id=chat, chat_type=kind) == expected
