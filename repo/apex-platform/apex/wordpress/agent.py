"""Authorized local inventory sources: WP-CLI (read-only, allowlisted) and the APEX diagnostic plugin JSON."""
from __future__ import annotations
import json, shutil, subprocess
from pathlib import Path

ALLOWED = {("core", "version"), ("plugin", "list"), ("theme", "list"), ("core", "check-update")}


def run_wpcli(path: str, args: list[str], timeout: float = 30.0) -> list | dict | str:
    """Run an allowlisted read-only WP-CLI command against a local install the operator owns."""
    if tuple(args[:2]) not in ALLOWED:
        raise PermissionError(f"wp {' '.join(args[:2])} is not in the read-only allowlist")
    exe = shutil.which("wp")
    if not exe:
        raise FileNotFoundError("wp-cli not installed")
    cmd = [exe, "--path=" + path, "--skip-plugins", "--skip-themes", *args, "--format=json"] if args[:2] != ("core", "version") else [exe, f"--path={path}", *args]
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, check=True).stdout
    try:
        return json.loads(out)
    except ValueError:
        return out.strip()


def inventory_from_wpcli(path: str) -> dict:
    return {"core_version": run_wpcli(path, ["core", "version"]), "plugins": run_wpcli(path, ["plugin", "list"]), "themes": run_wpcli(path, ["theme", "list"]), "source": "wp-cli"}


SENSITIVE_KEYS = {"password", "secret", "key", "token", "salt", "auth"}


def import_agent_inventory(doc: dict) -> dict:
    """Validate and normalise diagnostic-agent JSON. Any secret-looking key is rejected, never ingested."""
    def walk(o, path=""):
        if isinstance(o, dict):
            for k, v in o.items():
                if any(s in k.lower() for s in SENSITIVE_KEYS) and v not in (None, "", False, True):
                    raise ValueError(f"inventory contains secret-like key {path}/{k}; refusing to ingest")
                walk(v, f"{path}/{k}")
        elif isinstance(o, list):
            for i in o:
                walk(i, path)
    walk(doc)
    if doc.get("schema") != "apex-wp-diagnostic/1":
        raise ValueError("unsupported inventory schema")
    plugins = [{"slug": p["slug"], "name": p.get("name"), "version": p.get("version"), "active": bool(p.get("active"))} for p in doc.get("plugins", [])]
    themes = [{"slug": t["slug"], "name": t.get("name"), "version": t.get("version"), "active": bool(t.get("active")), "parent": t.get("parent")} for t in doc.get("themes", [])]
    core = doc.get("core") or {}
    php = doc.get("php") or {}
    cfg = doc.get("config") or {}
    return {"core_version": core.get("version") or doc.get("wordpress_version"), "php_version": php.get("version") or doc.get("php_version"),
            "multisite": bool(doc.get("multisite") or core.get("multisite") or cfg.get("is_multisite")),
            "constants": {k: bool(v) for k, v in {**(doc.get("constants") or {}), **cfg}.items()}, "plugins": plugins, "themes": themes, "source": "diagnostic-agent"}
