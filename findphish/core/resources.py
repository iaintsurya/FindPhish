"""Finding the files that ship with the package.

The model and the word list have to be found whether FindPhish was
installed with pip, run from a checkout, or used from a zip file. The
standard library way of doing that is importlib.resources, and that is
what is used here. Nothing in the package looks at the current working
directory to find its own files.
"""
from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from functools import lru_cache
from importlib import resources

RESOURCE_PACKAGE = "findphish.resources"


@dataclass(frozen=True)
class Resource:
    """One file that ships with the package."""

    name: str
    path: str
    size: int
    sha256: str
    expected_sha256: str | None = None

    @property
    def matches_manifest(self) -> bool | None:
        """True when the file matches the manifest, None when unknown."""
        if self.expected_sha256 is None:
            return None
        return self.sha256 == self.expected_sha256


def _resource_dir() -> str:
    """The real directory holding the packaged resources.

    The package is always on disk for a normal install and for a checkout,
    so the path is worked out from where this file lives. That keeps the
    lookup working no matter what the current directory happens to be.
    """
    package_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    candidate = os.path.join(package_dir, "resources")
    if os.path.isdir(candidate):
        return candidate
    # a zipped package: fall back to the resource reader
    try:
        return str(resources.files(RESOURCE_PACKAGE))
    except (ModuleNotFoundError, TypeError):
        return candidate


def resource_path(name: str) -> str:
    """The full path of a packaged file."""
    directory = _resource_dir()
    if os.path.isdir(directory):
        return os.path.join(directory, name)
    return os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                        "resources", name)


def sha256_of(path: str) -> str:
    """The checksum of a file, used to spot a damaged model."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for block in iter(lambda: handle.read(65536), b""):
            digest.update(block)
    return digest.hexdigest()


@lru_cache(maxsize=1)
def manifest() -> dict:
    """The checksums of the packaged files, or an empty dict if missing."""
    path = resource_path("manifest.json")
    if not os.path.exists(path):
        return {}
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError):
        return {}
    return data if isinstance(data, dict) else {}


def manifest_schema() -> dict:
    """What the manifest says about the model, or an empty dict."""
    schema = manifest().get("schema")
    return schema if isinstance(schema, dict) else {}


def feature_fingerprint(feature_names) -> str:
    """A short fingerprint of an ordered list of feature names.

    Two feature lists that give the same fingerprint have the same names
    in the same order.
    """
    joined = "\n".join(feature_names)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


@lru_cache(maxsize=8)
def resource(name: str) -> Resource:
    """Look up a packaged file and check it against the manifest."""
    path = resource_path(name)
    if not os.path.exists(path):
        raise FileNotFoundError(f"{name} is missing from the installed package")
    size = os.path.getsize(path)
    checksum = sha256_of(path)
    expected = manifest().get(name, {}).get("sha256")
    return Resource(name=name, path=path, size=size, sha256=checksum,
                    expected_sha256=expected)


MODEL_NAME = "model.pkl"
WORDLIST_NAME = "wordlist.txt"


def model_path() -> str:
    """Where the trained model lives."""
    return resource_path(MODEL_NAME)


def wordlist_path() -> str:
    """Where the word list lives."""
    return resource_path(WORDLIST_NAME)


def write_manifest(directory: str | None = None, schema: dict | None = None) -> dict:
    """Write the checksum manifest for the packaged files.

    The schema section says which features the model was trained on and in
    what order, so that a model can be checked against the code that uses
    it rather than only against its file size.
    """
    directory = directory or _resource_dir()
    os.makedirs(directory, exist_ok=True)
    entries = {}
    for name in (MODEL_NAME, WORDLIST_NAME):
        path = os.path.join(directory, name)
        if os.path.exists(path):
            entries[name] = {"sha256": sha256_of(path),
                             "size": os.path.getsize(path)}
    if schema is not None:
        entries["schema"] = schema
    path = os.path.join(directory, "manifest.json")
    temporary = path + ".tmp"
    with open(temporary, "w", encoding="utf-8") as handle:
        json.dump(entries, handle, indent=2, sort_keys=True)
        handle.write("\n")
    os.replace(temporary, path)
    return entries
