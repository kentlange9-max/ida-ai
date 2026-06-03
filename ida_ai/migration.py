"""Configuration migration and validation helpers."""

import copy
import json
import os

from .config import DEFAULT_CONFIG


def deep_merge_defaults(current, defaults=None):
    defaults = defaults or DEFAULT_CONFIG
    result = copy.deepcopy(defaults)
    for key, value in (current or {}).items():
        if isinstance(value, dict) and isinstance(result.get(key), dict):
            merged = dict(result[key])
            merged.update(value)
            result[key] = merged
        else:
            result[key] = value
    return result


def validate_config(cfg):
    errors = []
    warnings = []

    features = cfg.get("features")
    if not isinstance(features, dict):
        errors.append("features must be a dictionary")
    else:
        missing = [k for k in DEFAULT_CONFIG["features"] if k not in features]
        if missing:
            warnings.append(f"missing feature flags: {', '.join(missing)}")

    if cfg.get("cache_backend") not in ("memory", "redis", "disk"):
        errors.append("cache_backend must be memory, redis, or disk")
    if cfg.get("swarm_backend") not in ("memory", "redis", "rabbitmq"):
        errors.append("swarm_backend must be memory, redis, or rabbitmq")
    if cfg.get("disassembler") not in ("ida", "ghidra", "binja", "auto"):
        errors.append("disassembler must be ida, ghidra, binja, or auto")
    if cfg.get("sandbox_backend") not in ("restrictedpython", "docker"):
        errors.append("sandbox_backend must be restrictedpython or docker")

    for key in ("ida_server_port", "instance_base_port", "ghidra_server_port", "binja_server_port", "cache_ttl", "sandbox_timeout", "distributed_worker_max_turns", "query_history_limit", "taint_max_lines", "taint_max_functions"):
        try:
            int(cfg.get(key))
        except Exception:
            errors.append(f"{key} must be an integer")

    if cfg.get("collaborative_permissions") not in ("read-only", "read-write", "admin"):
        errors.append("collaborative_permissions must be read-only, read-write, or admin")
    if not isinstance(cfg.get("collaborative_auth_tokens", {}), dict):
        errors.append("collaborative_auth_tokens must be a dictionary")
    if not isinstance(cfg.get("taint_policies", {}), dict):
        errors.append("taint_policies must be a dictionary")

    provider_order = cfg.get("provider_order", [])
    valid_providers = {"custom", "openrouter", "groq", "wisgate", "samba", "ollama"}
    invalid = [p for p in provider_order if p not in valid_providers]
    if invalid:
        warnings.append(f"unknown providers in provider_order: {', '.join(invalid)}")

    return {"ok": not errors, "errors": errors, "warnings": warnings}


def migrate_config_file(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as fh:
            current = json.load(fh)
    else:
        current = {}
    migrated = deep_merge_defaults(current)
    validation = validate_config(migrated)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(migrated, fh, indent=2)
    return {"path": path, "validation": validation, "keys": len(migrated)}
