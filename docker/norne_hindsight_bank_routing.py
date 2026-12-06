"""Resolve the optional shared bank for explicitly configured sessions."""

from gateway.whatsapp_identity import expand_whatsapp_aliases


def shared_bank_id(config, *, platform, user_id, chat_id, chat_type):
    routes = config.get("shared_bank") or {}
    bank = routes.get("bank_id")
    if not bank:
        return None
    if platform == "cron":
        return bank if routes.get("cron") is True else None
    if platform != "whatsapp" or chat_type not in {"dm", "group"}:
        return None

    sender_aliases = expand_whatsapp_aliases(user_id)
    if not any(
        sender_aliases & expand_whatsapp_aliases(user)
        for user in routes.get("whatsapp_users", ())
    ):
        return None
    if chat_type == "dm":
        return bank if sender_aliases & expand_whatsapp_aliases(chat_id) else None
    return bank if chat_id in routes.get("whatsapp_groups", ()) else None
