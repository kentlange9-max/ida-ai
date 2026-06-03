# IDA-AI Enhancement Suite

This document describes the 27-feature enhancement suite for IDA-AI, providing advanced capabilities across performance, intelligence, analysis, interoperability, user experience, knowledge management, and security.

## Quick Start

### 1. Check Feature Status

```bash
python setup_enhancements.py --check
```

### 2. Install Features You Need

```bash
# Install everything
python setup_enhancements.py --all

# Or install by category
python setup_enhancements.py --group performance
python setup_enhancements.py --group intelligence
python setup_enhancements.py --group interop

# Or install specific features
python setup_enhancements.py --feature distributed_swarm
python setup_enhancements.py --feature ghidra_support
```

### 3. Enable Features in Config

Edit `config.json` or modify `config.py`:

```json
{
  "features": {
    "distributed_swarm": true,
    "analysis_cache": true,
    "crypto_detection": true
  }
}
```

## Feature Categories

### Performance & Scalability

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Distributed Swarm** | `distributed_swarm` | 🔨 In Progress | Redis or RabbitMQ |
| **Analysis Cache** | `analysis_cache` | 📋 Planned | Redis (optional) |
| **Function Prioritization** | `function_prioritization` | 📋 Planned | NetworkX |
| **Parallel IDA Instances** | `parallel_instances` | 📋 Planned | Multiple IDA licenses |

**Distributed Swarm**: Scale analysis across multiple machines. Each worker claims tasks from a shared queue and reports progress to the coordinator.

**Analysis Cache**: Cache decompilation, xrefs, and string extraction to eliminate redundant IDA API calls. Supports memory, Redis, and disk backends.

**Function Prioritization**: Analyze call graphs to identify high-impact functions first using centrality and PageRank algorithms.

**Parallel Instances**: Run multiple IDA Pro instances in parallel with load balancing across instances.

### LLM & Intelligence

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Custom Models** | `custom_models` | 📋 Planned | Fine-tuned model endpoint |
| **Prompt Templates** | `prompt_templates` | 📋 Planned | Jinja2 |
| **Multi-Agent System** | `multi_agent` | 📋 Planned | None |
| **Context-Aware Embeddings** | `context_aware_embeddings` | 📋 Planned | Fine-tuned sentence-transformers |

**Custom Models**: Support for fine-tuned models specialized for reverse engineering patterns.

**Prompt Templates**: Binary-type-specific system prompts (kernel drivers, game engines, malware, embedded firmware).

**Multi-Agent System**: Specialized sub-agents for crypto detection, string analysis, protocol extraction, and taint tracking.

**Context-Aware Embeddings**: Domain-specific embeddings for improved RAG retrieval.

### Analysis Capabilities

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Exploit Generation** | `exploit_generation` | 📋 Planned | None |
| **Crypto Detection** | `crypto_detection` | 📋 Planned | Crypto constant database |
| **Anti-Analysis Detection** | `anti_analysis_detection` | 📋 Planned | Pattern database |
| **Taint Tracking** | `taint_tracking` | 📋 Planned | IDA debugger |

**Exploit Generation**: Extended hunter mode with ROP chain construction, heap spray patterns, and pwntools exploit skeletons.

**Crypto Detection**: Identify AES, RSA, SHA, and other algorithms via S-box and constant matching.

**Anti-Analysis Detection**: Detect anti-debug, anti-VM, and obfuscation techniques.

**Taint Tracking**: Runtime taint analysis integrated with IDA debugger for dataflow tracking.

### Interoperability

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Ghidra Support** | `ghidra_support` | 📋 Planned | ghidra-bridge |
| **Binary Ninja Support** | `binja_support` | 📋 Planned | Binary Ninja license |
| **r2pipe Export** | `r2pipe_export` | 📋 Planned | r2pipe |
| **LLVM Export** | `llvm_export` | 📋 Planned | Clang/LLVM |
| **Decompiler Fusion** | `decompiler_fusion` | 📋 Planned | Multiple decompilers |

**Ghidra Support**: Full adapter for working with Ghidra instead of IDA Pro.

**Binary Ninja Support**: HLIL/MLIL access through Binary Ninja adapter.

**r2pipe Export**: Generate radare2 analysis scripts and r2 type definitions.

**LLVM Export**: Convert analyzed functions to LLVM IR for recompilation.

**Decompiler Fusion**: Combine output from multiple decompilers for consensus-based results.

### User Experience

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **VSCode Extension** | `vscode_extension` | 📋 Planned | VSCode |
| **Analysis Replay** | `analysis_replay` | 📋 Planned | None |
| **Natural Language Query** | `natural_language_query` | 📋 Planned | spaCy (optional) |
| **Progress Estimation** | `progress_estimation` | 📋 Planned | scikit-learn |

**VSCode Extension**: Native integration with hover docs, go-to-definition, and inline annotations.

**Analysis Replay**: Record and replay analysis sessions for training and debugging.

**Natural Language Query**: Search functions using natural language (e.g., "Find all functions that write to the registry").

**Progress Estimation**: ML-based ETA prediction for long-running swarm operations.

### Knowledge Management

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Cross-Binary Correlation** | `cross_binary_correlation` | 📋 Planned | None |
| **Version Control** | `version_control` | 📋 Planned | None |
| **Collaborative Analysis** | `collaborative_analysis` | 📋 Planned | PostgreSQL or MongoDB |
| **Documentation Export** | `documentation_export` | 📋 Planned | MkDocs |

**Cross-Binary Correlation**: Link similar functions across multiple binaries for knowledge transfer.

**Version Control**: Git-like versioning with commit, diff, and rollback support.

**Collaborative Analysis**: Multi-user sessions with shared knowledge base and real-time sync.

**Documentation Export**: Generate static documentation sites (MkDocs/Sphinx) from analysis results.

### Security & Reliability

| Feature | Flag | Status | Requirements |
|---------|------|--------|--------------|
| **Sandboxed Execution** | `sandboxed_execution` | 📋 Planned | Docker |
| **Audit Trail** | `audit_trail` | 📋 Planned | None |

**Sandboxed Execution**: Run LLM-generated code in isolated Docker containers before applying to IDB.

**Audit Trail**: Comprehensive undo system with before/after snapshots and rollback support.

## Architecture

The enhancement suite follows a modular, pluggable architecture:

```
ida_ai/
├── base.py              # Base classes and interfaces
├── utils.py             # Common utilities
├── swarm.py             # Distributed coordination
├── cache.py             # Multi-backend caching
├── prioritizer.py       # Call graph analysis
├── instance_pool.py     # Parallel IDA instances
├── templates.py         # Prompt template system
├── multi_agent.py       # Specialized agents
├── taint.py             # Taint tracking
├── disasm.py            # Disassembler abstraction
├── collaborative.py     # Multi-user analysis
└── versioning.py        # IDB version control
```

Each module:
- Inherits from `BaseModule` for consistent lifecycle
- Checks feature flags before activation
- Gracefully degrades if dependencies are missing
- Maintains backward compatibility with existing code

## Configuration

All features are controlled via the `features` dictionary in `config.py`:

```python
"features": {
    "distributed_swarm": False,
    "analysis_cache": False,
    # ... (all 27 features)
}
```

Additional per-feature configuration:

```python
# Distributed Swarm
"swarm_backend": "redis",
"swarm_redis_url": "redis://localhost:6379",

# Analysis Cache
"cache_backend": "memory",
"cache_ttl": 3600,

# Disassembler Selection
"disassembler": "ida",  # "ida", "ghidra", or "binja"
```

## Development Status

- ✅ **Complete**: Feature fully implemented and tested
- 🔨 **In Progress**: Currently being developed
- 📋 **Planned**: Specification complete, not yet started
- ⚠️ **Blocked**: Waiting on external dependency

Current status: Task 1 (Core Infrastructure) complete. Ready for feature implementation.

## Testing

Property-based tests validate universal correctness properties:

```bash
# Run all tests
pytest tests/

# Run specific property tests
pytest tests/test_cache_properties.py
pytest tests/test_swarm_properties.py
```

## Contributing

When implementing a new feature:

1. Check the feature flag: `if not is_feature_enabled(config, "my_feature"): return`
2. Inherit from `BaseModule` if appropriate
3. Add dependencies to `setup_enhancements.py`
4. Update this README with status
5. Write property tests for core behaviors

## License

Same as IDA-AI core (see main README.md)

## Support

For issues specific to the enhancement suite:
- Check `AGENTS.md` for architecture details
- Review `design.md` and `requirements.md` in `.kiro/specs/ida-ai-enhancement-suite/`
- Open an issue with `[Enhancement Suite]` prefix
