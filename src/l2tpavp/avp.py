"""L2TP AVP handling: header, attribute resolution, hidden rules and budget."""

from __future__ import annotations

import hashlib
import json

ERROR = "invalid l2tp message"
STAGES = ("header", "avps", "hidden", "budget", "verdict")
MESSAGE_TYPES = ("control-connect", "control-reply", "control-request", "data")
VERSIONS = (2, 3)
VENDORS = (0, 9, 3561)
IETF_AVPS = ("host-name", "message-type", "proxy-auth", "result-code", "vendor-name")
VENDOR_AVPS = {
    "9": ("cisco-avpair", "cisco-nas-port"),
    "3561": ("ms-chap-domain", "ms-primary-dns"),
}
CONTROL_TYPES = ("control-connect", "control-reply", "control-request")
MAX_AVPS = 16
MAX_HIDDEN = 2
HIDDEN_MTU = 1400
MIN_MTU = 576
MAX_MTU = 1500
MAX_VALUE = 128


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii():
        raise ValueError(ERROR)
    if not 1 <= len(value) <= limit:
        raise ValueError(ERROR)
    return value


def _count(value, low, high):
    if not isinstance(value, int) or isinstance(value, bool):
        raise ValueError(ERROR)
    if not low <= value <= high:
        raise ValueError(ERROR)
    return value


def _flag(value):
    if not isinstance(value, bool):
        raise ValueError(ERROR)
    return value


def _attribute_name(value):
    text = _text(value, 32)
    if text[0] not in "abcdefghijklmnopqrstuvwxyz":
        raise ValueError(ERROR)
    return text


def _value(value):
    text = _text(value, MAX_VALUE)
    if len(text) % 2 or len(text) < 8:
        raise ValueError(ERROR)
    if any(char not in "0123456789abcdef" for char in text):
        raise ValueError(ERROR)
    return text


def canonical_message(message):
    """Serialize a submitted message into comparable canonical bytes."""
    return json.dumps(
        message, ensure_ascii=True, sort_keys=True, separators=(",", ":")
    ).encode("ascii")


def digest_of(message):
    """Derive the lowercase hexadecimal digest of a submitted message."""
    return hashlib.sha256(canonical_message(message)).hexdigest()


def l2tp_profile(policy="strict"):
    """Report the attribute vocabulary, the vendor table and the budgets."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    return {
        "policy": policy,
        "message_types": list(MESSAGE_TYPES),
        "versions": list(VERSIONS),
        "vendors": list(VENDORS),
        "ietf_avps": list(IETF_AVPS),
        "vendor_avps": {name: list(items) for name, items in VENDOR_AVPS.items()},
        "max_avps": MAX_AVPS,
        "max_hidden": MAX_HIDDEN,
        "hidden_mtu": HIDDEN_MTU,
        "stages": list(STAGES),
    }


def parse_header(raw):
    """Check the envelope, the tunnel triple and the message type."""
    if not isinstance(raw, dict):
        raise ValueError(ERROR)
    if set(raw) != {"tunnel", "message"}:
        raise ValueError(ERROR)
    tunnel = raw["tunnel"]
    if not isinstance(tunnel, dict) or set(tunnel) != {"id", "version", "mtu"}:
        raise ValueError(ERROR)
    version = _count(tunnel["version"], 1, 15)
    if version not in VERSIONS:
        raise ValueError(ERROR)
    message = raw["message"]
    if not isinstance(message, dict) or set(message) != {"type", "avps"}:
        raise ValueError(ERROR)
    kind = _text(message["type"], 24)
    if kind not in MESSAGE_TYPES:
        raise ValueError(ERROR)
    if not isinstance(message["avps"], list) or len(message["avps"]) < 1:
        raise ValueError(ERROR)
    return {
        "state": "header",
        "stage": "header",
        "stages": list(STAGES[:1]),
        "source": raw,
        "tunnel": {
            "id": _count(tunnel["id"], 1, 65535),
            "version": version,
            "mtu": _count(tunnel["mtu"], MIN_MTU, MAX_MTU),
        },
        "type": kind,
        "avps": [],
        "dropped": 0,
        "hidden": 0,
    }


def check_avps(state):
    """Resolve each AVP: keep known, refuse unknown mandatory, drop unknown optional."""
    if state.get("state") != "header":
        return state
    raw = state["source"]["message"]["avps"]
    if not isinstance(raw, list) or len(raw) < 1:
        raise ValueError(ERROR)
    kept = []
    dropped = 0
    for entry in raw:
        if not isinstance(entry, dict) or set(entry) != {"vendor", "attr", "mandatory", "hidden", "value"}:
            raise ValueError(ERROR)
        vendor = _count(entry["vendor"], 0, 65535)
        attr = _attribute_name(entry["attr"])
        mandatory = _flag(entry["mandatory"])
        hidden = _flag(entry["hidden"])
        value = _value(entry["value"])
        if vendor == 0:
            known = attr in IETF_AVPS
        elif vendor in VENDORS:
            known = attr in VENDOR_AVPS[str(vendor)]
        else:
            known = False
        if not known:
            if mandatory:
                raise ValueError(ERROR)
            dropped += 1
            continue
        kept.append(
            {
                "vendor": vendor,
                "attr": attr,
                "mandatory": mandatory,
                "hidden": hidden,
                "value": value,
            }
        )
    if len(kept) > MAX_AVPS:
        raise ValueError(ERROR)
    out = dict(state)
    out["avps"] = kept
    out["dropped"] = dropped
    out["state"] = "avps"
    out["stage"] = "avps"
    out["stages"] = list(STAGES[:2])
    return out


def check_hidden(state):
    """Check hidden attributes: only proxy auth, at most two, on a wide tunnel."""
    if state.get("state") != "avps":
        return state
    hidden = [item for item in state["avps"] if item["hidden"]]
    if hidden:
        if state["tunnel"]["version"] != 3:
            raise ValueError(ERROR)
        if state["tunnel"]["mtu"] < HIDDEN_MTU:
            raise ValueError(ERROR)
        if len(hidden) > MAX_HIDDEN:
            raise ValueError(ERROR)
        for item in hidden:
            if item["vendor"] != 0 or item["attr"] != "proxy-auth":
                raise ValueError(ERROR)
    out = dict(state)
    out["hidden"] = len(hidden)
    out["state"] = "hidden"
    out["stage"] = "hidden"
    out["stages"] = list(STAGES[:3])
    return out


def check_budget(state):
    """Check that control messages carry the mandatory message type attribute."""
    if state.get("state") != "hidden":
        return state
    if state["type"] in CONTROL_TYPES:
        names = [item["attr"] for item in state["avps"] if item["vendor"] == 0]
        if "message-type" not in names:
            raise ValueError(ERROR)
    out = dict(state)
    out["state"] = "budget"
    out["stage"] = "budget"
    out["stages"] = list(STAGES[:4])
    return out


def _reject(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "reason": reason,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "type": "",
        "tunnel": 0,
        "kept": 0,
        "dropped": 0,
        "hidden": 0,
        "decision": "",
        "digest": "",
    }


def run_l2tp(raw, policy="strict"):
    """Walk header, avps, hidden, budget and verdict."""
    if policy not in ("relaxed", "strict"):
        raise ValueError(ERROR)
    if not isinstance(raw, dict):
        return _reject("header", "malformed_header")
    try:
        parsed = parse_header(raw)
    except ValueError:
        return _reject("header", "malformed_header")
    try:
        resolved = check_avps(parsed)
    except ValueError:
        return _reject("avps", "attribute_refused")
    try:
        screened = check_hidden(resolved)
    except ValueError:
        return _reject("hidden", "hidden_refused")
    try:
        budgeted = check_budget(screened)
    except ValueError:
        return _reject("budget", "message_type_missing")
    return {
        "state": "published",
        "stage": "verdict",
        "reason": "",
        "stages": list(STAGES),
        "type": budgeted["type"],
        "tunnel": budgeted["tunnel"]["id"],
        "version": budgeted["tunnel"]["version"],
        "mtu": budgeted["tunnel"]["mtu"],
        "kept": len(budgeted["avps"]),
        "dropped": budgeted["dropped"],
        "hidden": budgeted["hidden"],
        "policy": policy,
        "decision": "accept",
        "digest": digest_of(raw),
    }