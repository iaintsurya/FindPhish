"""Where FindPhish keeps its files and what it is allowed to do.

The settings come from four places, and the earlier one always wins:

    1. the options given on the command line
    2. environment variables
    3. the configuration file
    4. the built in defaults

The configuration directory follows the usual convention for each
operating system, so nothing is written next to the code.
"""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from typing import Any

try:
    from platformdirs import user_cache_dir, user_config_dir
except ImportError:  # pragma: no cover - platformdirs is a dependency
    def user_cache_dir(appname: str) -> str:
        return os.path.join(os.path.expanduser("~"), ".cache", appname)

    def user_config_dir(appname: str) -> str:
        return os.path.join(os.path.expanduser("~"), ".config", appname)

APP_NAME = "findphish"

# The score at which a link is called suspicious.
SUSPICIOUS_THRESHOLD = 0.45

# The score at which a link is called phishing.
PHISHING_THRESHOLD = 0.75

# A domain registered this recently is treated as suspicious.
RECENT_DOMAIN_DAYS = 30

# A host name seen in passive DNS this recently is treated as suspicious.
RECENT_PDNS_DAYS = 30


def default_cache_dir() -> str:
    """Where the downloaded feeds and the saved answers are kept."""
    override = os.environ.get("FINDPHISH_CACHE_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return user_cache_dir(APP_NAME)


def default_config_dir() -> str:
    """Where the configuration file is kept."""
    override = os.environ.get("FINDPHISH_CONFIG_DIR")
    if override:
        return os.path.abspath(os.path.expanduser(override))
    return user_config_dir(APP_NAME)


@dataclass
class Settings:
    """Everything that can be changed about how FindPhish behaves."""

    cache_dir: str = field(default_factory=default_cache_dir)
    config_dir: str = field(default_factory=default_config_dir)
    suspicious_threshold: float = SUSPICIOUS_THRESHOLD
    phishing_threshold: float = PHISHING_THRESHOLD
    recent_domain_days: int = RECENT_DOMAIN_DAYS
    recent_pdns_days: int = RECENT_PDNS_DAYS
    use_live_feeds: bool = True
    use_passive_dns: bool = True
    use_domain_age: bool = True
    follow_shorteners: bool = True
    redact_urls: bool = True
    offline: bool = False

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    def replace(self, **changes: Any) -> "Settings":
        """A copy with some values changed."""
        data = self.to_dict()
        data.update({key: value for key, value in changes.items() if value is not None})
        return Settings(**data)


def config_file_path(config_dir: str) -> str:
    return os.path.join(config_dir, "config.json")


def load_config(config_dir: str) -> dict[str, Any]:
    """Read the configuration file, if there is one."""
    path = config_file_path(config_dir)
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def save_config(config_dir: str, data: dict[str, Any]) -> str:
    """Write the configuration file."""
    os.makedirs(config_dir, exist_ok=True)
    path = config_file_path(config_dir)
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(data, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)
    return path


def environment_overrides() -> dict[str, Any]:
    """Settings that the environment asks for."""
    overrides: dict[str, Any] = {}
    cache = os.environ.get("FINDPHISH_CACHE_DIR")
    if cache:
        overrides["cache_dir"] = os.path.abspath(os.path.expanduser(cache))
    if os.environ.get("FINDPHISH_OFFLINE"):
        overrides["offline"] = True
    if os.environ.get("FINDPHISH_NO_LIVE"):
        overrides["use_live_feeds"] = False
    if os.environ.get("FINDPHISH_NO_REDACT"):
        overrides["redact_urls"] = False
    threshold = os.environ.get("FINDPHISH_THRESHOLD")
    if threshold:
        try:
            overrides["suspicious_threshold"] = float(threshold)
        except ValueError:
            pass
    return overrides


def build_settings(config_dir: str | None = None, cache_dir: str | None = None,
                   **overrides: Any) -> Settings:
    """Put the settings together.

    The order is: the built in defaults, then the configuration file, then
    the environment, then whatever was given on the command line. The last
    one wins, so a command line option always beats an environment variable.
    """
    # keep what was actually given, because a value that was not given
    # must not be written over the configuration file
    given_config_dir = config_dir
    given_cache_dir = cache_dir

    config_dir = config_dir or default_config_dir()
    cache_dir = cache_dir or default_cache_dir()
    settings = Settings(cache_dir=cache_dir, config_dir=config_dir)

    stored = load_config(config_dir)
    known = set(Settings().to_dict())
    settings = settings.replace(**{k: v for k, v in stored.items() if k in known})
    settings = settings.replace(**environment_overrides())

    # the values that were given directly are the last word
    direct = dict(overrides)
    if given_config_dir is not None:
        direct['config_dir'] = given_config_dir
    if given_cache_dir is not None:
        direct['cache_dir'] = given_cache_dir
    settings = settings.replace(**{k: v for k, v in direct.items() if v is not None})
    return settings
