#!/usr/bin/env python3
"""
Verification script for Task 1: Core Infrastructure and Shared Utilities

This script validates that all deliverables are working correctly.
"""

import sys


def test_config_loading():
    """Test that config loads with all 27 feature flags."""
    print("[*] Testing config loading...")
    from ida_ai.config import get_config
    
    config = get_config()
    features = config.get('features', {})
    
    assert len(features) == 27, f"Expected 27 features, got {len(features)}"
    
    # Check all expected features exist
    expected_features = [
        'distributed_swarm', 'analysis_cache', 'function_prioritization', 'parallel_instances',
        'custom_models', 'prompt_templates', 'multi_agent', 'context_aware_embeddings',
        'exploit_generation', 'crypto_detection', 'anti_analysis_detection', 'taint_tracking',
        'ghidra_support', 'binja_support', 'r2pipe_export', 'llvm_export', 'decompiler_fusion',
        'vscode_extension', 'analysis_replay', 'natural_language_query', 'progress_estimation',
        'cross_binary_correlation', 'version_control', 'collaborative_analysis', 'documentation_export',
        'sandboxed_execution', 'audit_trail'
    ]
    
    for feature in expected_features:
        assert feature in features, f"Missing feature: {feature}"
    
    print("    ✓ Config loads successfully with 27 features")
    return True


def test_base_classes():
    """Test that all base classes can be imported and have required methods."""
    print("[*] Testing base classes...")
    from ida_ai.base import BaseModule, CacheBackend, DisassemblerAdapter, SpecializedAgent, TaskQueue
    
    # Check BaseModule
    assert hasattr(BaseModule, 'initialize'), "BaseModule missing initialize()"
    assert hasattr(BaseModule, 'shutdown'), "BaseModule missing shutdown()"
    assert hasattr(BaseModule, 'is_enabled'), "BaseModule missing is_enabled()"
    
    # Check CacheBackend
    assert hasattr(CacheBackend, 'get'), "CacheBackend missing get()"
    assert hasattr(CacheBackend, 'set'), "CacheBackend missing set()"
    assert hasattr(CacheBackend, 'invalidate'), "CacheBackend missing invalidate()"
    
    # Check DisassemblerAdapter
    assert hasattr(DisassemblerAdapter, 'decompile'), "DisassemblerAdapter missing decompile()"
    assert hasattr(DisassemblerAdapter, 'get_xrefs_to'), "DisassemblerAdapter missing get_xrefs_to()"
    assert hasattr(DisassemblerAdapter, 'rename_function'), "DisassemblerAdapter missing rename_function()"
    
    # Check SpecializedAgent
    assert hasattr(SpecializedAgent, 'analyze'), "SpecializedAgent missing analyze()"
    assert hasattr(SpecializedAgent, 'get_tool_subset'), "SpecializedAgent missing get_tool_subset()"
    
    # Check TaskQueue
    assert hasattr(TaskQueue, 'submit'), "TaskQueue missing submit()"
    assert hasattr(TaskQueue, 'claim'), "TaskQueue missing claim()"
    
    print("    ✓ All base classes importable with required methods")
    return True


def test_utilities():
    """Test utility functions."""
    print("[*] Testing utilities...")
    from ida_ai.utils import (
        get_cache_key, format_address, parse_address,
        truncate_string, hash_data, is_feature_enabled,
        merge_dicts
    )
    
    # Test cache key generation
    key = get_cache_key('decomp', 0x401000)
    assert key == 'decomp:0x401000', f"Cache key mismatch: {key}"
    
    # Test address formatting
    addr = format_address(0x401000)
    assert addr == '0x401000', f"Address format mismatch: {addr}"
    
    # Test address parsing
    parsed = parse_address('0x401000')
    assert parsed == 0x401000, f"Address parse mismatch: {parsed}"
    
    # Test string truncation
    truncated = truncate_string('x' * 10000, max_len=100)
    assert len(truncated) < 200, "Truncation failed"
    assert 'truncated' in truncated, "Truncation indicator missing"
    
    # Test hashing
    h = hash_data('test')
    assert len(h) == 64, f"Hash length mismatch: {len(h)}"
    
    # Test feature flag checking
    from ida_ai.config import get_config
    config = get_config()
    enabled = is_feature_enabled(config, 'distributed_swarm')
    assert isinstance(enabled, bool), "Feature flag check failed"
    
    # Test dict merging
    base = {'a': 1, 'b': {'c': 2}}
    override = {'b': {'d': 3}, 'e': 4}
    merged = merge_dicts(base, override)
    assert merged['a'] == 1, "Dict merge failed"
    assert merged['b']['c'] == 2, "Dict merge failed (nested)"
    assert merged['b']['d'] == 3, "Dict merge failed (override)"
    assert merged['e'] == 4, "Dict merge failed (new key)"
    
    print("    ✓ All utility functions working correctly")
    return True


def test_module_structure():
    """Test that all expected modules exist."""
    print("[*] Testing module structure...")
    
    expected_modules = [
        'ida_ai.base',
        'ida_ai.utils',
        'ida_ai.swarm',
        'ida_ai.cache',
        'ida_ai.prioritizer',
        'ida_ai.instance_pool',
        'ida_ai.templates',
        'ida_ai.multi_agent',
        'ida_ai.taint',
        'ida_ai.disasm',
        'ida_ai.collaborative',
        'ida_ai.versioning',
    ]
    
    import importlib
    for module_name in expected_modules:
        try:
            importlib.import_module(module_name)
        except ImportError as e:
            print(f"    ✗ Failed to import {module_name}: {e}")
            return False
    
    print(f"    ✓ All {len(expected_modules)} modules importable")
    return True


def test_setup_script():
    """Test that setup script runs without errors."""
    print("[*] Testing setup script...")
    import subprocess
    
    try:
        result = subprocess.run(
            [sys.executable, 'setup_enhancements.py', '--list'],
            capture_output=True,
            text=True,
            timeout=10
        )
        
        if result.returncode != 0:
            print(f"    ✗ Setup script failed with exit code {result.returncode}")
            return False
        
        # Check that output contains expected content
        if 'Feature Groups' not in result.stdout:
            print("    ✗ Setup script output missing 'Feature Groups'")
            return False
        
        if 'distributed_swarm' not in result.stdout:
            print("    ✗ Setup script output missing 'distributed_swarm'")
            return False
        
        print("    ✓ Setup script runs successfully")
        return True
    except Exception as e:
        print(f"    ✗ Setup script failed: {e}")
        return False


def main():
    print("="*70)
    print("Task 1 Verification: Core Infrastructure and Shared Utilities")
    print("="*70)
    print()
    
    tests = [
        test_config_loading,
        test_base_classes,
        test_utilities,
        test_module_structure,
        test_setup_script,
    ]
    
    results = []
    for test in tests:
        try:
            result = test()
            results.append(result)
        except Exception as e:
            print(f"    ✗ Test failed with exception: {e}")
            results.append(False)
        print()
    
    print("="*70)
    print(f"Results: {sum(results)}/{len(results)} tests passed")
    print("="*70)
    
    if all(results):
        print("\n✅ Task 1 verification PASSED - All tests successful!")
        return 0
    else:
        print("\n❌ Task 1 verification FAILED - Some tests failed")
        return 1


if __name__ == "__main__":
    sys.exit(main())
