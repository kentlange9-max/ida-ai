"""Global configuration for IDA-AI suite."""

import os
import json

DEFAULT_CONFIG = {
    "groq_api_keys": [],
    "samba_api_keys": [],
    "samba_models": [
        "DeepSeek-V3.1",
        "Meta-Llama-3.3-70B-Instruct",
        "Llama-4-Maverick-17B-128E-Instruct",
        "DeepSeek-V3.2",
    ],
    "samba_url": "https://api.sambanova.ai/v1/chat/completions",
    "wisgate_api_keys": [],
    "wisgate_url": "https://api.wisgate.ai/v1/chat/completions",
    "openrouter_api_keys": [],
    "openrouter_url": "https://openrouter.ai/api/v1/chat/completions",
    "openrouter_model": "nvidia/nemotron-3-super-120b-a12b:free",
    "ollama_url": "http://localhost:11434/v1/chat/completions",
    "ollama_model": "hf.co/mradermacher/DeepSeek-R1-Distill-Qwen-7B-Uncensored-GGUF:Q6_K",
    "model": "meta-llama/llama-4-scout-17b-16e-instruct",
    "groq_url": "https://api.groq.com/openai/v1/chat/completions",
    "ida_server_host": "127.0.0.1",
    "ida_server_port": 13370,
    "autonomous_mode": True,
    "max_auto_turns": 300,
    "max_tokens": 192000,
    "temperature": 0.3,
    "generate_yara": False,
    "provider_order": [
        "openrouter",
    ],
    "enable_semantic_search": True,
    "enable_web_search": True,
    "session_persistence": True,
    "architect_max_turns": 200,
    "auto_embed_decomp": False,
    
    # ═══════════════════════════════════════════════════════════════════════
    # Enhancement Suite Feature Flags
    # ═══════════════════════════════════════════════════════════════════════
    "features": {
        # Performance & Scalability
        "distributed_swarm": False,           # Distributed task coordination (Redis/RabbitMQ)
        "analysis_cache": False,              # Multi-backend caching (memory/Redis/disk)
        "function_prioritization": False,     # Call graph analysis for smart scheduling
        "parallel_instances": False,          # Multiple IDA Pro instances
        
        # LLM & Intelligence
        "custom_models": False,               # Fine-tuned model support
        "prompt_templates": False,            # Binary-type-specific prompts
        "multi_agent": False,                 # Specialized sub-agents
        "context_aware_embeddings": False,    # Domain-specific RAG
        
        # Analysis Capabilities
        "exploit_generation": False,          # Extended hunter mode with ROP/heap spray
        "crypto_detection": False,            # Crypto algorithm identification
        "anti_analysis_detection": False,     # Anti-debug/VM/obfuscation detection
        "taint_tracking": False,              # Dynamic taint analysis
        
        # Interoperability
        "ghidra_support": False,              # Ghidra bridge adapter
        "binja_support": False,               # Binary Ninja adapter
        "r2pipe_export": False,               # radare2 script generation
        "llvm_export": False,                 # LLVM IR export
        "decompiler_fusion": False,           # Multi-decompiler consensus
        
        # User Experience
        "vscode_extension": False,            # VSCode integration
        "analysis_replay": False,             # Session recording/replay
        "natural_language_query": False,      # Semantic function search
        "progress_estimation": False,         # ML-based ETA prediction
        
        # Knowledge Management
        "cross_binary_correlation": False,    # Function similarity across binaries
        "version_control": False,             # Git-like IDB versioning
        "collaborative_analysis": False,      # Multi-user sessions
        "documentation_export": False,        # MkDocs/Sphinx site generation
        
        # Security & Reliability
        "sandboxed_execution": False,         # Docker sandbox for LLM code
        "audit_trail": False,                 # Comprehensive rollback system
    },
    
    # ═══════════════════════════════════════════════════════════════════════
    # Enhancement Suite Configuration
    # ═══════════════════════════════════════════════════════════════════════
    
    # Distributed Swarm
    "swarm_backend": "redis",                # "redis" or "rabbitmq"
    "swarm_redis_url": "redis://localhost:6379",
    "swarm_rabbitmq_url": "amqp://localhost:5672",
    "swarm_master_mode": False,              # True for coordinator, False for worker
    "distributed_worker_max_turns": 30,       # Agent turns per distributed task
    
    # Analysis Cache
    "cache_backend": "memory",               # "memory", "redis", or "disk"
    "cache_redis_url": "redis://localhost:6379",
    "cache_disk_path": "~/.ida_ai/cache",
    "cache_ttl": 3600,                       # Default TTL in seconds
    "cache_max_size": 1000,                  # Max entries for memory cache
    
    # Function Prioritization
    "prioritization_algorithm": "centrality", # "centrality", "pagerank", or "custom"
    
    # Parallel Instances
    "instance_count": None,                  # None = CPU count, or specific number
    "instance_base_port": 13370,
    "ida_path": None,                        # Optional ida64 executable path for auto-launch
    "idb_path": None,                        # Optional IDB path for auto-launch
    "ida_server_script": None,               # Optional ida_server.py path for auto-launch

    # Custom Models
    "custom_model_url": None,
    "custom_model_auth": None,
    "custom_model": "custom-re-model",
    
    # Prompt Templates
    "prompt_template_dir": "~/.ida_ai/prompts",
    "auto_detect_binary_type": True,
    
    # Multi-Agent
    "enabled_agents": ["crypto", "string", "protocol", "taint"],

    # Taint Tracking
    "taint_max_lines": 10000,
    "taint_max_functions": 100,
    "taint_policies": {"sources": {}, "sinks": {}},

    # Context-Aware Embeddings
    "embedding_model": "sentence-transformers/all-MiniLM-L6-v2",
    "embedding_cache_max_items": 10000,
    "hybrid_search_collection": "knowledge",
    
    # Disassembler Selection
    "disassembler": "ida",                   # "ida", "ghidra", "binja", or "auto"
    "disassembler_auto_detect": True,
    "disassembler_order": ["ida", "ghidra", "binja"],
    "ghidra_server_host": "127.0.0.1",
    "ghidra_server_port": 13371,
    "binja_server_host": "127.0.0.1",
    "binja_server_port": 13372,
    
    # Collaborative Analysis
    "collaborative_db_url": None,            # PostgreSQL or MongoDB URL
    "collaborative_user_id": None,
    "collaborative_permissions": "read-write",
    "collaborative_auth_required": False,
    "collaborative_auth_token": None,
    "collaborative_auth_tokens": {},         # {"user": {"token": "...", "permissions": "read-write"}}

    # Natural Language Query
    "query_history_limit": 500,

    # Documentation Export
    "docs_export_build": False,
    "docs_export_deploy_target": None,

    # Cross-Binary Correlation
    "similarity_threshold": 0.45,
    "cluster_threshold": 0.75,
    
    # Sandbox
    "sandbox_backend": "restrictedpython",   # "restrictedpython" or "docker"
    "sandbox_timeout": 5,                    # Seconds
    
    # Audit Trail
    "snapshot_max_count": 50,
    "snapshot_max_age_days": 30,
}

_cfg = None

def _env_list(name):
    value = os.environ.get(name, "")
    if not value:
        return []
    return [item.strip() for item in value.split(",") if item.strip()]

def load_config():
    global _cfg
    cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config.json")
    _cfg = dict(DEFAULT_CONFIG)
    if os.path.exists(cfg_path):
        with open(cfg_path, "r") as f:
            _cfg.update(json.load(f))
    env_keys = {
        "groq_api_keys": "IDA_AI_GROQ_API_KEYS",
        "samba_api_keys": "IDA_AI_SAMBA_API_KEYS",
        "wisgate_api_keys": "IDA_AI_WISGATE_API_KEYS",
        "openrouter_api_keys": "IDA_AI_OPENROUTER_API_KEYS",
    }
    for cfg_key, env_name in env_keys.items():
        values = _env_list(env_name)
        if values:
            _cfg[cfg_key] = values
    return _cfg

def get_config():
    global _cfg
    if _cfg is None:
        load_config()
    return _cfg

def save_config():
    cfg_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), "config.json")
    with open(cfg_path, "w") as f:
        json.dump(_cfg, f, indent=2)
