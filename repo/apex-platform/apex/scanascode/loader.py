"""Hardened loading of YAML/JSON configuration documents.

Untrusted input: size-limited, safe YAML only, no anchors/aliases or merge
keys (billion-laughs), no duplicate keys, bounded depth and node count.
"""
from __future__ import annotations

import json
from pathlib import Path

import yaml

MAX_BYTES = 512 * 1024
MAX_DEPTH = 24
MAX_NODES = 20_000


class ConfigError(ValueError):
    """Raised with one or more precise problems (`problems` is a list of strings)."""

    def __init__(self, problems: list[str] | str):
        self.problems = [problems] if isinstance(problems, str) else list(problems)
        super().__init__("; ".join(self.problems))


class _Loader(yaml.SafeLoader):
    pass


def _no_alias(loader, event):  # noqa: ARG001
    raise ConfigError("YAML anchors and aliases are not permitted in APEX configuration")


def _construct_mapping(loader: _Loader, node, deep=False):
    seen = set()
    for k, _v in node.value:
        if k.tag == "tag:yaml.org,2002:merge":
            raise ConfigError("YAML merge keys ('<<') are not permitted")
        key = loader.construct_object(k, deep=True)
        if key in seen:
            raise ConfigError(f"duplicate key {key!r} at line {k.start_mark.line + 1}")
        seen.add(key)
    return yaml.SafeLoader.construct_mapping(loader, node, deep)


_Loader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _construct_mapping)
# Drop alias support by overriding composer behaviour.
_Loader.compose_node = lambda self, parent, index: _compose(self, parent, index)  # type: ignore


def _compose(self, parent, index):
    if self.check_event(yaml.events.AliasEvent):
        _no_alias(self, None)
    return yaml.SafeLoader.compose_node(self, parent, index)


def _check_shape(obj, depth=0, counter=None):
    counter = counter if counter is not None else [0]
    counter[0] += 1
    if counter[0] > MAX_NODES:
        raise ConfigError(f"document exceeds {MAX_NODES} nodes")
    if depth > MAX_DEPTH:
        raise ConfigError(f"document nesting exceeds {MAX_DEPTH} levels")
    if isinstance(obj, dict):
        for k, v in obj.items():
            if not isinstance(k, str):
                raise ConfigError(f"non-string key {k!r}")
            _check_shape(v, depth + 1, counter)
    elif isinstance(obj, list):
        for v in obj:
            _check_shape(v, depth + 1, counter)
    elif obj is not None and not isinstance(obj, (str, int, float, bool)):
        raise ConfigError(f"unsupported value type {type(obj).__name__}")


def loads(text: str | bytes, fmt: str | None = None) -> dict:
    raw = text.encode() if isinstance(text, str) else text
    if len(raw) > MAX_BYTES:
        raise ConfigError(f"configuration exceeds {MAX_BYTES} bytes")
    try:
        s = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise ConfigError("configuration must be UTF-8")
    try:
        if fmt == "json" or (fmt is None and s.lstrip().startswith("{")):
            data = json.loads(s, parse_constant=lambda c: (_ for _ in ()).throw(ConfigError(f"invalid constant {c}")))
        else:
            data = yaml.load(s, Loader=_Loader)  # noqa: S506 - restricted SafeLoader subclass
    except ConfigError:
        raise
    except (yaml.YAMLError, json.JSONDecodeError, RecursionError) as e:
        raise ConfigError(f"parse error: {e}")
    if not isinstance(data, dict):
        raise ConfigError("configuration root must be a mapping")
    _check_shape(data)
    return data


def load_file(path: str | Path) -> dict:
    p = Path(path)
    if not p.is_file():
        raise ConfigError(f"configuration file not found: {p}")
    if p.stat().st_size > MAX_BYTES:
        raise ConfigError(f"configuration exceeds {MAX_BYTES} bytes")
    fmt = "json" if p.suffix.lower() == ".json" else None
    return loads(p.read_bytes(), fmt)
