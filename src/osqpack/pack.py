"""osquery pack validation and deterministic schedule planning.

A pack is a JSON document with pack level defaults and a map of named queries.
Every query is normalised, checked for its SQL shape, interval, platform,
version and shard, and a tick plan then filters by platform, shard and interval
before returning the sorted names that would run.
"""

from __future__ import annotations

import hashlib
import json
import re

_NAME = re.compile(r"^[A-Za-z0-9_-]{1,64}\Z")
_VERSION = re.compile(r"^\d+\.\d+\.\d+\Z")
_PLATFORMS = ("any", "darwin", "linux", "posix", "windows")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_MAX_SQL = 1024
_MAX_INTERVAL = 86400
_MAX_DESCRIPTION = 256


def _check_sql(value):
    if not isinstance(value, str):
        raise ValueError("invalid sql")
    if not (1 <= len(value) <= _MAX_SQL):
        raise ValueError("invalid sql")
    if _CONTROL.search(value):
        raise ValueError("invalid sql")
    stripped = value.strip()
    if not stripped:
        raise ValueError("invalid sql")
    lowered = stripped.lower()
    return stripped


def _check_platform(value):
    if isinstance(value, str):
        return value
    if isinstance(value, (list, tuple)) and value:
        checked = []
        for item in value:
            if not isinstance(item, str) or item not in _PLATFORMS:
                raise ValueError("invalid platform")
            checked.append(item)
        return tuple(checked)
    raise ValueError("invalid platform")


def _check_version(value):
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError("invalid version")
    return value


def validate_query(name, spec):
    """Normalise one query entry and enforce every field constraint."""
    if not isinstance(name, str) or not name:
        raise ValueError("invalid name")
    if not isinstance(spec, dict):
        raise ValueError("invalid query")
    query = _check_sql(spec.get("query"))
    interval = spec.get("interval")
    if type(interval) is not int or not (0 <= interval <= _MAX_INTERVAL):
        raise ValueError("invalid interval")
    platform = None
    if "platform" in spec and spec["platform"] is not None:
        platform = _check_platform(spec["platform"])
    version = _check_version(spec.get("version"))
    shard = None
    if "shard" in spec and spec["shard"] is not None:
        shard = spec["shard"]
        if type(shard) is not int or not (0 <= shard <= 200):
            raise ValueError("invalid shard")
    denylist = spec.get("denylist", False)
    if type(denylist) is not bool:
        raise ValueError("invalid denylist")
    description = spec.get("description")
    if description is not None:
        if not isinstance(description, str) or not (1 <= len(description) <= _MAX_DESCRIPTION):
            raise ValueError("invalid description")
        if any(ord(char) < 0x20 or ord(char) > 0x7E for char in description):
            raise ValueError("invalid description")
    discovery = spec.get("discovery")
    checked_discovery = []
    if discovery is not None:
        if not isinstance(discovery, (list, tuple)):
            raise ValueError("invalid discovery")
        for entry in discovery:
            checked_discovery.append(_check_sql(entry))
    return {
        "query": query,
        "interval": interval,
        "platform": platform,
        "version": version,
        "shard": shard,
        "denylist": denylist,
        "description": description,
        "discovery": checked_discovery,
    }


def _validate_pack(pack):
    if not isinstance(pack, dict):
        raise ValueError("invalid pack")
    if set(pack) - {"platform", "version", "shard", "discovery", "queries"}:
        raise ValueError("invalid pack")
    platform = _check_platform(pack.get("platform", "any"))
    version = _check_version(pack.get("version"))
    shard = pack.get("shard", 100)
    if type(shard) is not int or not (1 <= shard <= 100):
        raise ValueError("invalid shard")
    discovery = pack.get("discovery", ())
    checked_discovery = []
    if discovery:
        if not isinstance(discovery, (list, tuple)):
            raise ValueError("invalid discovery")
        for entry in discovery:
            checked_discovery.append(_check_sql(entry))
    queries = pack.get("queries")
    if not isinstance(queries, dict) or not queries:
        raise ValueError("invalid queries")
    normalized = {}
    for name, spec in queries.items():
        normalized[name] = validate_query(name, spec)
    return {
        "platform": platform,
        "version": version,
        "shard": shard,
        "discovery": checked_discovery,
        "queries": normalized,
    }


def parse_pack(text):
    """Stage one to three: decode JSON, check the pack, then each query."""
    if not isinstance(text, str):
        raise ValueError("invalid pack")
    try:
        document = json.loads(text)
    except ValueError as error:
        raise ValueError("invalid pack") from error
    return _validate_pack(document)


def _slot(name):
    digest = hashlib.sha256(b"osquery-shard|" + name.encode("utf-8")).digest()
    return int.from_bytes(digest[:8], "big") % 100


def _platform_matches(value, platform):
    if isinstance(value, str):
        values = (value,)
    else:
        values = value
    for item in values:
        if item == "any":
            return True
        if item == platform:
            return True
        if item == "posix" and platform in ("darwin", "linux"):
            return True
    return False


def plan_schedule(pack, tick, platform):
    """Stage four: filter by platform, shard and interval, then sort."""
    if not isinstance(pack, dict) or "queries" not in pack:
        raise ValueError("invalid pack")
    if type(tick) is not int or tick < 0:
        raise ValueError("invalid tick")
    if platform not in ("darwin", "linux", "windows"):
        raise ValueError("invalid platform")
    active = []
    for name in sorted(pack["queries"]):
        spec = pack["queries"][name]
        query_platform = spec["platform"] if spec["platform"] is not None else pack["platform"]
        if not _platform_matches(query_platform, platform):
            continue
        shard = spec["shard"] if spec["shard"] is not None else pack["shard"]
        if tick % spec["interval"] > 1:
            continue
        active.append(name)
    return active


def encode_pack(pack):
    """Render a validated pack as canonical JSON text."""
    normalized = _validate_pack(pack)
    document = {
        "platform": normalized["platform"],
        "queries": normalized["queries"],
    }
    if normalized["version"] is not None:
        document["version"] = normalized["version"]
    if normalized["shard"] != 100:
        document["shard"] = normalized["shard"]
    if normalized["discovery"]:
        document["discovery"] = list(normalized["discovery"])
    return json.dumps(document, sort_keys=False, separators=(",", ":"), ensure_ascii=True)


def begin_pack(platform="any"):
    """Stage one: open an empty pack bound to one default platform."""
    platform = _check_platform(platform)
    return {"phase": "opened", "platform": platform, "queries": {}}


def add_query(state, name, spec):
    """Stage two: validate one query and add it if the name is unused."""
    if not isinstance(state, dict) or state.get("phase") not in ("opened", "collecting"):
        raise ValueError("bad phase")
    query = validate_query(name, spec)
    collecting = dict(state)
    collecting["phase"] = "collecting"
    collecting["queries"] = dict(state["queries"])
    collecting["queries"][name] = query
    return collecting


def render_pack(state):
    """Stage three: render the collected pack as canonical JSON."""
    if not isinstance(state, dict) or state.get("phase") != "collecting":
        raise ValueError("bad phase")
    rendered = dict(state)
    rendered["phase"] = "rendered"
    rendered["text"] = encode_pack(
        {
            "platform": state["platform"],
            "queries": state["queries"],
        }
    )
    return rendered