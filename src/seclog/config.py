"""Configuration: built-in defaults + user TOML, strictly validated (DESIGN D-07, P-05, §7)."""

from __future__ import annotations

import copy
import ipaddress
import re
import tomllib
from dataclasses import dataclass
from importlib import resources
from pathlib import Path
from typing import Any

from seclog.model import Severity
from seclog.timeutil import parse_timezone


class ConfigError(Exception):
    pass


# Element types for lists that are empty by default (type cannot be inferred from the default).
_EMPTY_LIST_TYPES: dict[str, type] = {
    "general.allow_ips": str,
    "rules.web_rate.exclude_paths": str,
    "rules.sudo_sensitive_cmd.allow": dict,
}
_REGEX_KEYS = {"signatures", "watchlist"}
_SEVERITY_KEYS = {"severity", "severity_if_success"}
_ZERO_ALLOWED = {"general.time_gap_seconds"}


def default_text() -> str:
    return resources.files("seclog").joinpath("defaults.toml").read_text(encoding="utf-8")


def _type_name(t: type) -> str:
    return {
        str: "string",
        int: "integer",
        float: "number",
        bool: "boolean",
        list: "array",
        dict: "table",
    }.get(t, t.__name__)


def _check_type(value: Any, expected: type, path: str) -> None:
    ok = isinstance(value, expected)
    if expected is int and isinstance(value, bool):
        ok = False
    if expected is float and isinstance(value, int) and not isinstance(value, bool):
        ok = True
    if not ok:
        raise ConfigError(f"{path}: expected {_type_name(expected)}, got {_type_name(type(value))}")


def _merge(defaults: dict, user: dict, prefix: str = "") -> dict:
    out = copy.deepcopy(defaults)
    for key, value in user.items():
        path = f"{prefix}{key}"
        if key not in defaults:
            raise ConfigError(f"{path}: unknown key")
        default = defaults[key]
        if isinstance(default, dict):
            if not isinstance(value, dict):
                raise ConfigError(f"{path}: expected table, got {_type_name(type(value))}")
            out[key] = _merge(default, value, path + ".")
            continue
        _check_type(value, type(default), path)
        if isinstance(default, list):
            elem = type(default[0]) if default else _EMPTY_LIST_TYPES.get(path)
            if elem is not None:
                for i, item in enumerate(value):
                    _check_type(item, elem, f"{path}[{i}]")
        out[key] = value
    return out


def _validate_semantics(data: dict) -> None:
    general = data["general"]
    try:
        parse_timezone(general["timezone"])
    except ValueError as exc:
        raise ConfigError(f"general.timezone: {exc}") from None
    for key, value in general.items():
        path = f"general.{key}"
        if isinstance(value, int) and not isinstance(value, bool):
            minimum = 0 if path in _ZERO_ALLOWED else 1
            if value < minimum:
                raise ConfigError(f"{path}: must be >= {minimum}")
    if not 0 < general["detection_min_ratio"] <= 1:
        raise ConfigError("general.detection_min_ratio: must be in (0, 1]")
    for i, cidr in enumerate(general["allow_ips"]):
        try:
            ipaddress.ip_network(cidr, strict=False)
        except ValueError:
            raise ConfigError(f"general.allow_ips[{i}]: invalid IP network {cidr!r}") from None
    for name, rule in data["rules"].items():
        for key, value in rule.items():
            path = f"rules.{name}.{key}"
            if key in _SEVERITY_KEYS:
                try:
                    Severity.parse(value)
                except ValueError as exc:
                    raise ConfigError(f"{path}: {exc}") from None
            elif key in _REGEX_KEYS:
                for i, pattern in enumerate(value):
                    try:
                        re.compile(pattern)
                    except re.error as exc:
                        raise ConfigError(f"{path}[{i}]: invalid regex: {exc}") from None
            elif isinstance(value, int) and not isinstance(value, bool) and value < 1:
                raise ConfigError(f"{path}: must be >= 1")
    for i, entry in enumerate(data["rules"]["sudo_sensitive_cmd"]["allow"]):
        path = f"rules.sudo_sensitive_cmd.allow[{i}]"
        if set(entry) != {"user", "command"} or not all(isinstance(v, str) for v in entry.values()):
            raise ConfigError(f'{path}: expected {{ user = "...", command = "..." }}')


@dataclass(frozen=True)
class Config:
    data: dict[str, Any]
    source: str  # "built-in defaults" or the user file path

    @property
    def general(self) -> dict[str, Any]:
        return self.data["general"]

    @property
    def web(self) -> dict[str, Any]:
        return self.data["web"]

    def rule(self, name: str) -> dict[str, Any]:
        return self.data["rules"][name]


def load_config(path: str | None = None) -> Config:
    defaults = tomllib.loads(default_text())
    if path is None:
        _validate_semantics(defaults)
        return Config(defaults, "built-in defaults")
    try:
        user = tomllib.loads(Path(path).read_text(encoding="utf-8"))
    except OSError as exc:
        raise ConfigError(f"{path}: cannot read config: {exc.strerror or exc}") from None
    except tomllib.TOMLDecodeError as exc:
        raise ConfigError(f"{path}: invalid TOML: {exc}") from None
    merged = _merge(defaults, user)
    _validate_semantics(merged)
    return Config(merged, path)
