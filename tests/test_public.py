"""Public smoke tests for the L2TP AVP handling chain."""

from __future__ import annotations

import hashlib

import pytest

from l2tpavp import (
    STAGES,
    canonical_message,
    check_avps,
    check_budget,
    check_hidden,
    digest_of,
    l2tp_profile,
    parse_header,
    run_l2tp,
)

VALUE = "0011223344556677"


def avp(vendor=0, attr="host-name", mandatory=True, hidden=False, value=VALUE):
    return {
        "vendor": vendor,
        "attr": attr,
        "mandatory": mandatory,
        "hidden": hidden,
        "value": value,
    }


def message(version=3, mtu=1460, ident=42, kind="control-request", avps=None):
    return {
        "tunnel": {"id": ident, "version": version, "mtu": mtu},
        "message": {
            "type": kind,
            "avps": [avp(attr="message-type"), avp(attr="host-name")]
            if avps is None
            else [dict(item) for item in avps],
        },
    }


def headed(raw):
    return parse_header(raw)


def resolved(raw):
    return check_avps(headed(raw))


def screened(raw):
    return check_hidden(resolved(raw))


def test_profile_table_and_canonical_digest():
    front = l2tp_profile()
    assert front["versions"] == [2, 3]
    assert front["vendors"] == [0, 9, 3561]
    assert front["ietf_avps"] == [
        "host-name",
        "message-type",
        "proxy-auth",
        "result-code",
        "vendor-name",
    ]
    assert front["vendor_avps"] == {
        "9": ["cisco-avpair", "cisco-nas-port"],
        "3561": ["ms-chap-domain", "ms-primary-dns"],
    }
    assert front["max_avps"] == 16 and front["max_hidden"] == 2
    assert front["hidden_mtu"] == 1400 and front["stages"] == list(STAGES)
    with pytest.raises(ValueError):
        l2tp_profile("half")

    assert canonical_message({"b": 1, "a": 2}) == b'{"a":2,"b":1}'
    raw = message()
    assert digest_of(raw) == hashlib.sha256(canonical_message(raw)).hexdigest()
    one = headed(raw)
    assert one["state"] == "header" and one["stages"] == ["header"]
    assert one["tunnel"] == {"id": 42, "version": 3, "mtu": 1460}
    assert one["type"] == "control-request"


def test_header_versions_and_tunnel_bounds():
    with pytest.raises(ValueError):
        headed(message(version=1))
    with pytest.raises(ValueError):
        headed(message(version=4))
    with pytest.raises(ValueError):
        headed(message(mtu=575))
    with pytest.raises(ValueError):
        headed(message(mtu=1501))
    with pytest.raises(ValueError):
        headed(message(ident=0))
    with pytest.raises(ValueError):
        headed(message(ident=65536))
    with pytest.raises(ValueError):
        headed(message(kind="control-ack"))
    with pytest.raises(ValueError):
        headed(dict(message(), extra=1))
    with pytest.raises(ValueError):
        headed({"tunnel": {"id": 42, "version": 3}})

    assert headed(message(version=2))["tunnel"]["version"] == 2
    assert headed(message(kind="data"))["type"] == "data"


def test_attribute_resolution_and_drops():
    many = [avp(attr="host-name") for _ in range(17)]
    with pytest.raises(ValueError):
        resolved(message(avps=many))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(vendor=9999, mandatory=True)]))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(vendor=0, attr="tunnel-password", mandatory=True)]))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(vendor=9, attr="cisco-bogus", mandatory=True)]))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(value="0011223")]))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(value="00112233GG")]))
    with pytest.raises(ValueError):
        resolved(message(avps=[avp(attr="Host-Name")]))

    dropped = resolved(
        message(
            avps=[
                avp(attr="message-type"),
                avp(vendor=9999, mandatory=False),
                avp(vendor=0, attr="unknown-thing", mandatory=False),
            ]
        )
    )
    assert dropped["dropped"] == 2 and len(dropped["avps"]) == 1
    assert dropped["stages"] == list(STAGES[:2])
    kept = resolved(message(avps=[avp(attr="message-type"), avp(vendor=3561, attr="ms-primary-dns")]))
    assert len(kept["avps"]) == 2 and kept["dropped"] == 0


def test_hidden_attributes_rules():
    three = [avp(attr="proxy-auth", hidden=True), avp(attr="proxy-auth", hidden=True), avp(attr="proxy-auth", hidden=True)]
    with pytest.raises(ValueError):
        screened(message(avps=three))
    with pytest.raises(ValueError):
        screened(message(mtu=1399, avps=[avp(attr="proxy-auth", hidden=True)]))
    with pytest.raises(ValueError):
        screened(message(version=2, avps=[avp(attr="proxy-auth", hidden=True)]))
    with pytest.raises(ValueError):
        screened(message(avps=[avp(attr="host-name", hidden=True)]))

    two = screened(message(avps=[avp(attr="proxy-auth", hidden=True), avp(attr="proxy-auth", hidden=True)]))
    assert two["hidden"] == 2 and two["stages"] == list(STAGES[:3])
    plain = screened(message())
    assert plain["hidden"] == 0 and plain["stages"] == list(STAGES[:3])


def test_message_type_budget_and_rollback():
    with pytest.raises(ValueError):
        check_budget(screened(message(avps=[avp(attr="host-name")])))
    with pytest.raises(ValueError):
        check_budget(screened(message(kind="control-connect", avps=[avp(attr="host-name")])))
    assert check_budget(screened(message()))["stages"] == list(STAGES[:4])
    assert check_budget(screened(message(kind="data", avps=[avp(attr="host-name")])))["stage"] == "budget"

    out = run_l2tp(dict(message(), extra=1))
    assert out["state"] == "rejected" and out["stage"] == "header"
    assert out["stages"] == ["header"]
    assert out["type"] == "" and out["tunnel"] == 0 and out["kept"] == 0
    assert out["decision"] == "" and out["digest"] == ""

    out = run_l2tp(message(avps=[avp(vendor=9999, mandatory=True)]))
    assert out["stage"] == "avps" and out["stages"] == list(STAGES[:2])
    out = run_l2tp(message(avps=[avp(attr="host-name", hidden=True)]))
    assert out["stage"] == "hidden" and out["stages"] == list(STAGES[:3])
    out = run_l2tp(message(avps=[avp(attr="host-name")]))
    assert out["stage"] == "budget" and out["stages"] == list(STAGES[:4])

    done = run_l2tp(message())
    assert done["state"] == "published" and done["stages"] == list(STAGES)
    assert done["tunnel"] == 42 and done["kept"] == 2 and done["hidden"] == 0
    assert done["decision"] == "accept" and done["digest"] == digest_of(message())
    with pytest.raises(ValueError):
        run_l2tp(message(), "half")