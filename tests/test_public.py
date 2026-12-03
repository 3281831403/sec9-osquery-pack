"""Public contract tests for osquery pack handling."""

from __future__ import annotations

import pytest

from osqpack import (
    add_query,
    begin_pack,
    encode_pack,
    parse_pack,
    plan_schedule,
    render_pack,
    validate_query,
)

PACK_TEXT = (
    '{"platform":"linux","queries":{'
    '"processes":{"query":"select * from processes;","interval":300},'
    '"users":{"query":"select * from users;","interval":60,"platform":["linux","darwin"]}}}'
)
PACK = {
    "platform": "linux",
    "version": None,
    "shard": 100,
    "discovery": [],
    "queries": {
        "processes": {
            "query": "select * from processes;",
            "interval": 300,
            "platform": None,
            "version": None,
            "shard": None,
            "denylist": False,
            "description": None,
            "discovery": [],
        },
        "users": {
            "query": "select * from users;",
            "interval": 60,
            "platform": ("linux", "darwin"),
            "version": None,
            "shard": None,
            "denylist": False,
            "description": None,
            "discovery": [],
        },
    },
}
PROCESS_QUERY = {
    "query": "select * from processes;",
    "interval": 300,
    "platform": "linux",
    "version": "5.0.0",
    "shard": 50,
    "denylist": False,
    "description": "process inventory",
}


def test_public_query_validation() -> None:
    normalized = validate_query("processes", PROCESS_QUERY)
    assert normalized == {
        "query": "select * from processes;",
        "interval": 300,
        "platform": "linux",
        "version": "5.0.0",
        "shard": 50,
        "denylist": False,
        "description": "process inventory",
        "discovery": [],
    }
    assert validate_query("q1", {"query": "  select 1;  ", "interval": 1})["query"] == "select 1;"
    for bad_name in ("bad name", "", "x" * 65, "a.b"):
        with pytest.raises(ValueError):
            validate_query(bad_name, {"query": "select 1;", "interval": 60})
    for bad_spec in (
        {"query": "delete from processes;", "interval": 60},
        {"query": "", "interval": 60},
        {"query": "select 1;", "interval": 0},
        {"query": "select 1;", "interval": 86401},
        {"query": "select 1;", "interval": 60, "platform": "solaris"},
        {"query": "select 1;", "interval": 60, "version": "5.0"},
        {"query": "select 1;", "interval": 60, "shard": 0},
        {"query": "select 1;", "interval": 60, "shard": 150},
        {"query": "select 1;", "interval": 60, "denylist": "yes"},
        {"query": "select 1;", "interval": 60, "description": "bad\x07text"},
    ):
        with pytest.raises(ValueError):
            validate_query("q1", bad_spec)
    sharded = validate_query("q1", {"query": "select 1;", "interval": 60, "shard": 1})
    assert sharded["shard"] == 1
    assert validate_query("q1", {"query": "with x as (select 1) select * from x;", "interval": 60})


def test_public_pack_parsing() -> None:
    assert parse_pack(PACK_TEXT) == PACK
    with pytest.raises(ValueError):
        parse_pack("{")
    with pytest.raises(ValueError):
        parse_pack("[]")
    with pytest.raises(ValueError):
        parse_pack('{"queries":{}}')
    with pytest.raises(ValueError):
        parse_pack('{"platform":"linux"}')
    with pytest.raises(ValueError):
        parse_pack('{"queries":{"q":{"query":"select 1;","interval":60}},"extra":1}')
    with pytest.raises(ValueError):
        parse_pack('{"queries":{"q":{"query":"select 1;","interval":60,"platform":"solaris"}}}')
    with pytest.raises(ValueError):
        parse_pack('{"shard":0,"queries":{"q":{"query":"select 1;","interval":60}}}')


def test_public_pack_pipeline() -> None:
    state = begin_pack("linux")
    assert state["phase"] == "opened"
    with pytest.raises(ValueError):
        render_pack(state)
    state = add_query(state, "processes", {"query": "select * from processes;", "interval": 300})
    state = add_query(state, "users", {"query": "select * from users;", "interval": 60})
    assert state["phase"] == "collecting"
    with pytest.raises(ValueError):
        add_query(state, "users", {"query": "select 2;", "interval": 60})
    rendered = render_pack(state)
    assert rendered["phase"] == "rendered"
    assert rendered["text"] == (
        '{"platform":"linux","queries":{"processes":{"denylist":false,'
        '"description":null,"discovery":[],"interval":300,"platform":null,'
        '"query":"select * from processes;","shard":null,"version":null},'
        '"users":{"denylist":false,"description":null,"discovery":[],"interval":60,'
        '"platform":null,"query":"select * from users;","shard":null,"version":null}}}'
    )
    with pytest.raises(ValueError):
        add_query(rendered, "q", {"query": "select 1;", "interval": 60})
    with pytest.raises(ValueError):
        render_pack(rendered)


def test_public_schedule_planning() -> None:
    assert plan_schedule(PACK, 0, "linux") == ["processes", "users"]
    assert plan_schedule(PACK, 1, "linux") == []
    assert plan_schedule(PACK, 300, "linux") == ["processes", "users"]
    assert plan_schedule(PACK, 60, "darwin") == ["users"]
    assert plan_schedule(PACK, 0, "windows") == []
    sharded = parse_pack(
        '{"queries":{"quick":{"query":"select 1;","interval":1,"shard":1},'
        '"audit":{"query":"select 2;","interval":1,"shard":100}}}'
    )
    assert plan_schedule(sharded, 1, "linux") == ["audit"]
    with pytest.raises(ValueError):
        plan_schedule(PACK, -1, "linux")
    with pytest.raises(ValueError):
        plan_schedule(PACK, 0, "any")
    with pytest.raises(ValueError):
        plan_schedule({}, 0, "linux")


def test_public_canonical_json() -> None:
    text = encode_pack(PACK)
    assert text.startswith('{"platform":"linux","queries":{"processes":')
    assert parse_pack(text) == PACK
    assert encode_pack(parse_pack(text)) == text
    versioned = parse_pack(
        '{"platform":"darwin","version":"4.1.0","shard":25,"discovery":["select 1;"],'
        '"queries":{"q":{"query":"select 1;","interval":60}}}'
    )
    assert encode_pack(versioned) == (
        '{"discovery":["select 1;"],"platform":"darwin","queries":{"q":{"denylist":false,'
        '"description":null,"discovery":[],"interval":60,"platform":null,'
        '"query":"select 1;","shard":null,"version":null}},"shard":25,"version":"4.1.0"}'
    )
    with pytest.raises(ValueError):
        encode_pack({"queries": {}})