"""Base classes and interfaces for IDA-AI Enhancement Suite extensibility."""

from abc import ABC, abstractmethod


class BaseModule(ABC):
    """
    Base class for all enhancement suite modules.
    
    All new feature modules should inherit from this class to ensure
    consistent initialization, configuration, and lifecycle management.
    """
    
    def __init__(self, config):
        """
        Initialize module with configuration.
        
        Args:
            config: Configuration dictionary from config.py
        """
        self.config = config
        self._enabled = self._check_feature_flag()
    
    def _check_feature_flag(self):
        """Check if this module's feature flag is enabled in config."""
        feature_name = self._get_feature_name()
        return self.config.get("features", {}).get(feature_name, False)
    
    @abstractmethod
    def _get_feature_name(self):
        """
        Return the feature flag name for this module.
        
        Returns:
            str: Feature flag name (e.g., "distributed_swarm")
        """
        pass
    
    def is_enabled(self):
        """Check if this module is enabled via feature flags."""
        return self._enabled
    
    @abstractmethod
    def initialize(self):
        """
        Initialize the module. Called once during startup.
        
        This method should set up any required resources, connections,
        or state needed for the module to function.
        """
        pass
    
    @abstractmethod
    def shutdown(self):
        """
        Clean up module resources. Called during graceful shutdown.
        
        This method should close connections, save state, and release
        any resources held by the module.
        """
        pass


class CacheBackend(ABC):
    """
    Abstract base class for cache backends.
    
    Implementations: MemoryCache, RedisCache, DiskCache
    """
    
    @abstractmethod
    def get(self, key):
        """Retrieve value from cache. Returns None if not found."""
        pass
    
    @abstractmethod
    def set(self, key, value, ttl=None):
        """Store value in cache with optional TTL (seconds)."""
        pass
    
    @abstractmethod
    def delete(self, key):
        """Remove key from cache."""
        pass
    
    @abstractmethod
    def invalidate(self, pattern):
        """Invalidate all keys matching pattern."""
        pass
    
    @abstractmethod
    def get_stats(self):
        """Return cache statistics (hits, misses, size, etc.)."""
        pass


class DisassemblerAdapter(ABC):
    """
    Abstract base class for disassembler adapters.
    
    Enables IDA-AI to work with IDA Pro, Ghidra, and Binary Ninja
    through a unified interface.
    """
    
    @abstractmethod
    def decompile(self, address):
        """
        Get decompiled code for function at address.
        
        Args:
            address: Function address (int or hex string)
        
        Returns:
            str: Decompiled pseudocode
        """
        pass
    
    @abstractmethod
    def get_xrefs_to(self, address):
        """
        Get cross-references to address.
        
        Args:
            address: Target address
        
        Returns:
            list: List of addresses that reference target
        """
        pass
    
    @abstractmethod
    def get_xrefs_from(self, address):
        """
        Get cross-references from address.
        
        Args:
            address: Source address
        
        Returns:
            list: List of addresses referenced from source
        """
        pass
    
    @abstractmethod
    def rename_function(self, address, name):
        """
        Rename function at address.
        
        Args:
            address: Function address
            name: New function name
        """
        pass
    
    @abstractmethod
    def set_function_type(self, address, type_string):
        """
        Set function type/prototype.
        
        Args:
            address: Function address
            type_string: C-style function prototype
        """
        pass
    
    @abstractmethod
    def get_function_info(self, address):
        """
        Get function metadata.
        
        Args:
            address: Function address
        
        Returns:
            dict: Function info (name, size, type, flags, etc.)
        """
        pass
    
    @abstractmethod
    def list_functions(self, filter_pattern=None):
        """
        List all functions in binary.
        
        Args:
            filter_pattern: Optional regex filter for function names
        
        Returns:
            list: List of function addresses or info dicts
        """
        pass


class SpecializedAgent(ABC):
    """
    Base class for specialized analysis agents.
    
    Specialized agents focus on specific domains: crypto detection,
    string analysis, protocol extraction, taint tracking, etc.
    """
    
    def __init__(self, groq_client, ida_client, system_prompt):
        """
        Initialize specialized agent.
        
        Args:
            groq_client: GroqClient instance for LLM calls
            ida_client: IDAClient or DisassemblerAdapter for tool calls
            system_prompt: Custom system prompt for this agent's domain
        """
        self.groq_client = groq_client
        self.ida_client = ida_client
        self.system_prompt = system_prompt
        self.conversation_history = []
    
    @abstractmethod
    def analyze(self, context):
        """
        Perform specialized analysis.
        
        Args:
            context: Analysis context (function addresses, data, etc.)
        
        Returns:
            dict: Analysis results
        """
        pass
    
    @abstractmethod
    def get_tool_subset(self):
        """
        Return list of tools available to this specialized agent.
        
        Returns:
            list: Tool names that this agent can use
        """
        pass


class TaskQueue(ABC):
    """
    Abstract base class for distributed task queues.
    
    Implementations: RedisTaskQueue, RabbitMQTaskQueue
    """
    
    @abstractmethod
    def submit(self, task):
        """Submit task to queue. Returns task_id."""
        pass
    
    @abstractmethod
    def claim(self, worker_id):
        """Worker claims next available task. Returns Task or None."""
        pass
    
    @abstractmethod
    def complete(self, task_id, result):
        """Mark task as completed with result."""
        pass
    
    @abstractmethod
    def fail(self, task_id, error):
        """Mark task as failed with error message."""
        pass
    
    @abstractmethod
    def get_status(self, task_id):
        """Get current status of task."""
        pass
    
    @abstractmethod
    def list_pending(self):
        """List all pending tasks."""
        pass
