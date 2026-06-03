#!/usr/bin/env python3
"""
IDA-AI Enhancement Suite Setup Script

This script helps install dependencies for specific feature sets.
Instead of installing all enhancement dependencies at once, users can
selectively install only what they need.

Usage:
    python setup_enhancements.py --all                  # Install everything
    python setup_enhancements.py --swarm                # Distributed swarm only
    python setup_enhancements.py --interop              # Ghidra/Binja support
    python setup_enhancements.py --feature <name>       # Specific feature
    python setup_enhancements.py --list                 # List available features
"""

import subprocess
import sys
import argparse
import os


# Feature dependency mapping
FEATURE_DEPS = {
    "distributed_swarm": [
        "redis>=4.0.0",
        "pika>=1.3.0",
    ],
    "analysis_cache": [
        "redis>=4.0.0",  # Optional backend
    ],
    "function_prioritization": [
        "networkx>=3.0",
    ],
    "parallel_instances": [
        "psutil>=5.9.0",
    ],
    "prompt_templates": [
        "jinja2>=3.1.0",
    ],
    "context_aware_embeddings": [
        "chromadb>=0.4.0",
        "sentence-transformers>=2.2.0",
        "faiss-cpu>=1.7.0",
        "rapidfuzz>=3.0.0",
    ],
    "ghidra_support": [
        "ghidra-bridge>=0.3.0",
    ],
    "r2pipe_export": [
        "r2pipe>=1.6.0",
    ],
    "natural_language_query": [
        "spacy>=3.5.0",
    ],
    "progress_estimation": [
        "scikit-learn>=1.0.0",
    ],
    "collaborative_analysis": [
        "psycopg2-binary>=2.9.0",
        "pymongo>=4.0.0",
        "websockets>=10.0",
    ],
    "documentation_export": [
        "mkdocs>=1.4.0",
        "mkdocs-material>=9.0.0",
    ],
    "sandboxed_execution": [
        "docker>=6.0.0",
        "RestrictedPython>=6.0",
    ],
    "testing": [
        "pytest>=7.0.0",
        "pytest-asyncio>=0.20.0",
        "hypothesis>=6.68.0",
    ],
}

# Feature groups for convenience
FEATURE_GROUPS = {
    "performance": [
        "distributed_swarm",
        "analysis_cache",
        "function_prioritization",
        "parallel_instances",
    ],
    "intelligence": [
        "prompt_templates",
        "context_aware_embeddings",
    ],
    "interop": [
        "ghidra_support",
        "r2pipe_export",
    ],
    "ux": [
        "natural_language_query",
        "progress_estimation",
        "documentation_export",
    ],
    "collaboration": [
        "collaborative_analysis",
    ],
    "security": [
        "sandboxed_execution",
    ],
}


def install_packages(packages):
    """Install Python packages using pip."""
    if not packages:
        return True
    
    print(f"\n[*] Installing {len(packages)} packages...")
    for pkg in packages:
        print(f"    - {pkg}")
    
    try:
        subprocess.check_call(
            [sys.executable, "-m", "pip", "install"] + packages
        )
        print("[+] Installation successful!")
        return True
    except subprocess.CalledProcessError as e:
        print(f"[!] Installation failed: {e}")
        return False


def install_feature(feature_name):
    """Install dependencies for a specific feature."""
    if feature_name not in FEATURE_DEPS:
        print(f"[!] Unknown feature: {feature_name}")
        print("[*] Use --list to see available features")
        return False
    
    deps = FEATURE_DEPS[feature_name]
    print(f"\n[*] Installing dependencies for '{feature_name}'")
    return install_packages(deps)


def install_group(group_name):
    """Install dependencies for a feature group."""
    if group_name not in FEATURE_GROUPS:
        print(f"[!] Unknown group: {group_name}")
        print("[*] Available groups:", ", ".join(FEATURE_GROUPS.keys()))
        return False
    
    features = FEATURE_GROUPS[group_name]
    print(f"\n[*] Installing feature group '{group_name}'")
    print(f"[*] This includes: {', '.join(features)}")
    
    all_deps = set()
    for feature in features:
        all_deps.update(FEATURE_DEPS[feature])
    
    return install_packages(list(all_deps))


def install_all():
    """Install all enhancement suite dependencies."""
    print("\n[*] Installing ALL enhancement suite dependencies")
    print("[*] This may take several minutes...")
    
    all_deps = set()
    for deps in FEATURE_DEPS.values():
        all_deps.update(deps)
    
    return install_packages(list(all_deps))


def list_features():
    """List all available features and their dependencies."""
    print("\n" + "="*70)
    print("IDA-AI Enhancement Suite - Available Features")
    print("="*70)
    
    print("\n[Feature Groups]")
    for group, features in FEATURE_GROUPS.items():
        print(f"\n  {group}:")
        for feature in features:
            dep_count = len(FEATURE_DEPS[feature])
            print(f"    - {feature} ({dep_count} dependencies)")
    
    print("\n[Individual Features]")
    for feature, deps in sorted(FEATURE_DEPS.items()):
        print(f"\n  {feature}:")
        for dep in deps:
            print(f"    - {dep}")
    
    print("\n[Installation Examples]")
    print("  python setup_enhancements.py --all")
    print("  python setup_enhancements.py --group performance")
    print("  python setup_enhancements.py --feature distributed_swarm")
    print()


def check_installed():
    """Check which optional dependencies are already installed."""
    print("\n[*] Checking installed packages...")
    
    try:
        result = subprocess.check_output(
            [sys.executable, "-m", "pip", "list"],
            universal_newlines=True
        )
        installed = set()
        for line in result.split("\n")[2:]:  # Skip header
            if line.strip():
                pkg_name = line.split()[0].lower()
                installed.add(pkg_name)
        
        print("\n[Installed Enhancement Dependencies]")
        found_any = False
        for feature, deps in sorted(FEATURE_DEPS.items()):
            feature_installed = []
            for dep in deps:
                pkg_name = dep.split(">=")[0].split("==")[0].lower()
                if pkg_name in installed:
                    feature_installed.append(pkg_name)
            
            if feature_installed:
                found_any = True
                print(f"  {feature}: {', '.join(feature_installed)}")
        
        if not found_any:
            print("  (none installed yet)")
        
    except Exception as e:
        print(f"[!] Could not check installed packages: {e}")


def main():
    parser = argparse.ArgumentParser(
        description="Install IDA-AI Enhancement Suite dependencies",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python setup_enhancements.py --all              # Install everything
  python setup_enhancements.py --group performance # Performance features
  python setup_enhancements.py --feature distributed_swarm
  python setup_enhancements.py --list             # Show available features
  python setup_enhancements.py --check            # Check what's installed
        """
    )
    
    parser.add_argument("--all", action="store_true",
                       help="Install all enhancement dependencies")
    parser.add_argument("--group", metavar="GROUP",
                       help="Install feature group (performance, intelligence, interop, ux, collaboration, security)")
    parser.add_argument("--feature", metavar="FEATURE",
                       help="Install specific feature")
    parser.add_argument("--list", action="store_true",
                       help="List all available features")
    parser.add_argument("--check", action="store_true",
                       help="Check which dependencies are installed")
    
    args = parser.parse_args()
    
    if args.list:
        list_features()
        return 0
    
    if args.check:
        check_installed()
        return 0
    
    if args.all:
        success = install_all()
        return 0 if success else 1
    
    if args.group:
        success = install_group(args.group)
        return 0 if success else 1
    
    if args.feature:
        success = install_feature(args.feature)
        return 0 if success else 1
    
    # No arguments - show help
    parser.print_help()
    print("\nTip: Use --list to see all available features")
    return 0


if __name__ == "__main__":
    sys.exit(main())
