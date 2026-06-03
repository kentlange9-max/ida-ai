"""Utility functions for IDA-AI Enhancement Suite."""

import os
import json
import hashlib
from pathlib import Path


def get_workspace_dir(binary_name=None):
    """
    Get workspace directory for a binary.
    
    Args:
        binary_name: Name of binary (optional, uses current if None)
    
    Returns:
        Path: Workspace directory path
    """
    if binary_name:
        return Path(f".ida_ai_workspaces/{binary_name}")
    return Path(".ida_ai_workspaces")


def ensure_dir(path):
    """
    Ensure directory exists, create if necessary.
    
    Args:
        path: Directory path (str or Path)
    
    Returns:
        Path: Directory path
    """
    p = Path(path)
    p.mkdir(parents=True, exist_ok=True)
    return p


def load_json(path, default=None):
    """
    Load JSON file with error handling.
    
    Args:
        path: File path
        default: Default value if file doesn't exist or is invalid
    
    Returns:
        Parsed JSON data or default value
    """
    try:
        with open(path, "r") as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return default if default is not None else {}


def save_json(path, data, indent=2):
    """
    Save data as JSON file.
    
    Args:
        path: File path
        data: Data to serialize
        indent: JSON indentation (default: 2)
    """
    ensure_dir(Path(path).parent)
    with open(path, "w") as f:
        json.dump(data, f, indent=indent)


def hash_data(data):
    """
    Compute SHA-256 hash of data.
    
    Args:
        data: Data to hash (str or bytes)
    
    Returns:
        str: Hex digest of hash
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def expand_path(path):
    """
    Expand ~ and environment variables in path.
    
    Args:
        path: Path string
    
    Returns:
        str: Expanded absolute path
    """
    return os.path.abspath(os.path.expanduser(os.path.expandvars(path)))


def is_feature_enabled(config, feature_name):
    """
    Check if a feature is enabled in config.
    
    Args:
        config: Configuration dictionary
        feature_name: Name of feature flag
    
    Returns:
        bool: True if enabled
    """
    return config.get("features", {}).get(feature_name, False)


def get_cache_key(category, *args):
    """
    Generate cache key from category and arguments.
    
    Args:
        category: Cache category (e.g., "decomp", "xrefs_to")
        *args: Additional components (addresses, hashes, etc.)
    
    Returns:
        str: Cache key
    """
    components = [category]
    for arg in args:
        # Format integers as hex addresses for consistency
        if isinstance(arg, int):
            components.append(format_address(arg))
        else:
            components.append(str(arg))
    return ":".join(components)


def truncate_string(s, max_len=8000):
    """
    Truncate string to maximum length.
    
    Args:
        s: String to truncate
        max_len: Maximum length (default: 8000)
    
    Returns:
        str: Truncated string with indicator if truncated
    """
    if len(s) <= max_len:
        return s
    return s[:max_len] + f"\n... [truncated: {len(s) - max_len} more chars]"


def format_address(addr):
    """
    Format address as hex string.
    
    Args:
        addr: Address (int or str)
    
    Returns:
        str: Formatted hex address (e.g., "0x180001000")
    """
    if isinstance(addr, str):
        if addr.startswith("0x"):
            return addr
        try:
            addr = int(addr, 16 if "x" in addr.lower() else 10)
        except ValueError:
            return addr
    return f"0x{addr:x}"


def parse_address(addr_str):
    """
    Parse address string to integer.
    
    Args:
        addr_str: Address string (hex or decimal)
    
    Returns:
        int: Address as integer, or None if invalid
    """
    try:
        if isinstance(addr_str, int):
            return addr_str
        if addr_str.startswith("0x"):
            return int(addr_str, 16)
        return int(addr_str, 10)
    except (ValueError, AttributeError):
        return None


def merge_dicts(base, override):
    """
    Deep merge two dictionaries.
    
    Args:
        base: Base dictionary
        override: Override dictionary
    
    Returns:
        dict: Merged dictionary
    """
    result = dict(base)
    for key, value in override.items():
        if key in result and isinstance(result[key], dict) and isinstance(value, dict):
            result[key] = merge_dicts(result[key], value)
        else:
            result[key] = value
    return result


def get_module_info():
    """
    Get information about loaded enhancement modules.
    
    Returns:
        dict: Module information
    """
    import ida_ai
    
    modules = {
        "swarm": has_module("ida_ai.swarm"),
        "cache": has_module("ida_ai.cache"),
        "prioritizer": has_module("ida_ai.prioritizer"),
        "instance_pool": has_module("ida_ai.instance_pool"),
        "templates": has_module("ida_ai.templates"),
        "multi_agent": has_module("ida_ai.multi_agent"),
        "embeddings": has_module("ida_ai.embeddings"),
        "correlation": has_module("ida_ai.correlation"),
        "taint": has_module("ida_ai.taint"),
        "disasm": has_module("ida_ai.disasm"),
        "collaborative": has_module("ida_ai.collaborative"),
        "versioning": has_module("ida_ai.versioning"),
        "docs_export": has_module("ida_ai.docs_export"),
        "sandbox": has_module("ida_ai.sandbox"),
        "progress": has_module("ida_ai.progress"),
        "query": has_module("ida_ai.query"),
        "session_export": has_module("ida_ai.session_export"),
    }
    
    return {
        "version": getattr(ida_ai, "__version__", "unknown"),
        "modules": modules,
    }


def has_module(module_name):
    """
    Check if a module is available (not just a placeholder).
    
    Args:
        module_name: Full module name (e.g., "ida_ai.swarm")
    
    Returns:
        bool: True if module has real implementation
    """
    try:
        import importlib
        mod = importlib.import_module(module_name)
        # Check if it's just a placeholder (single comment line)
        source_file = getattr(mod, "__file__", None)
        if source_file and os.path.exists(source_file):
            with open(source_file, "r") as f:
                content = f.read().strip()
                # Placeholder files are very short (just a comment)
                return len(content) > 100
        return False
    except (ImportError, Exception):
        return False
