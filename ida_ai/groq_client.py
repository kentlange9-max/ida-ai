"""Multi-provider LLM client with Groq primary + multi-fallback.

Groq is tried first with round-robin key rotation.  When *all* Groq keys
are on cooldown, the client transparently fails over through WisGate →
OpenRouter → SambaNova, cycling through each provider's key pool so that
rate-limited key/model combos get time to recover.
"""

import time
import requests
import json
import os
import urllib3

# Suppress insecure request warnings since we will use verify=False for embedded environments
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Per-provider max output token limits (API hard caps)
PROVIDER_MAX_TOKENS = {
    "groq": 8192,
    "wisgate": 8192,
    "samba": 8192,
    "openrouter": 128000,   # most free models cap at 4k-16k but the API accepts high values
    "ollama": 32768,
    "custom": 32768,
}


class KeyRotator:
    """Round-robin key rotation with per-key cooldown on rate-limit."""

    def __init__(self, keys, label="key"):
        self.keys = list(keys)
        self.idx = 0
        self.cooldowns = {}           # key -> timestamp when it becomes usable
        self.label = label
        self._on_event = None

    def set_event_handler(self, handler):
        self._on_event = handler

    def _emit(self, level, msg):
        if self._on_event:
            self._on_event(level, msg)

    # ── Core API ──────────────────────────────────────────────
    def get(self):
        """Return the next usable key, sleeping if all are on cooldown."""
        now = time.time()
        for _ in range(len(self.keys)):
            k = self.keys[self.idx]
            if now >= self.cooldowns.get(k, 0):
                return k
            self.idx = (self.idx + 1) % len(self.keys)
        # All on cooldown
        wait = min(self.cooldowns.values()) - now
        if wait > 0:
            self._emit("warning", f"All {self.label} keys on cooldown. Sleeping {wait:.1f}s...")
            time.sleep(wait + 0.5)
        return self.keys[self.idx]

    def all_on_cooldown(self):
        """True if every key is currently rate-limited."""
        now = time.time()
        return all(now < self.cooldowns.get(k, 0) for k in self.keys)

    def mark_rate_limited(self, key, retry_after=5):
        self.cooldowns[key] = time.time() + retry_after
        self.idx = (self.idx + 1) % len(self.keys)
        short = key[-8:] if len(key) > 8 else key
        self._emit("warning", f"{self.label} key ...{short} rate-limited, rotating ({retry_after}s cooldown).")

    def advance(self):
        self.idx = (self.idx + 1) % len(self.keys)

    @property
    def active_key_index(self):
        return self.idx

    @property
    def total_keys(self):
        return len(self.keys)


class GroqClient:
    """Multi-provider LLM client: Groq (primary) → WisGate → OpenRouter → SambaNova (fallback).
    Also supports a local-only Ollama mode.
    """

    def __init__(self, keys, model, url, max_tokens=16384, temperature=0.3,
                 samba_keys=None, samba_models=None, samba_url=None,
                 wisgate_keys=None, wisgate_url=None,
                 openrouter_keys=None, openrouter_url=None, openrouter_model=None,
                 ollama_url=None, ollama_model=None,
                 provider_order=None,
                 custom_model_url=None, custom_model_auth=None, custom_model=None):
        # ── Groq (primary) ──
        self.groq_rotator = KeyRotator(keys, label="Groq")
        self.groq_model = model
        self.groq_url = url

        # ── WisGate ──
        self.wisgate_rotator = KeyRotator(wisgate_keys or [], label="WisGate")
        self.wisgate_url = wisgate_url or "https://api.wisgate.ai/v1/chat/completions"
        self.wisgate_model = "deepseek-v4-flash" 

        # ── OpenRouter ──
        self.openrouter_rotator = KeyRotator(openrouter_keys or [], label="OpenRouter")
        self.openrouter_url = openrouter_url or "https://openrouter.ai/api/v1/chat/completions"
        self.openrouter_model = openrouter_model or "tencent/hy3-preview:free"

        # ── SambaNova (fallback) ──
        self.samba_rotator = KeyRotator(samba_keys or [], label="SambaNova")
        self.samba_models = list(samba_models or [])
        self.samba_model_idx = 0
        self.samba_url = samba_url or "https://api.sambanova.ai/v1/chat/completions"

        # ── Ollama (Local) ──
        self.ollama_url = ollama_url or "http://localhost:11434/v1/chat/completions"
        self.ollama_model = ollama_model or "deepseek-coder-v2"
        self.ollama_rotator = KeyRotator(["ollama"], label="Ollama")

        # â”€â”€ Custom OpenAI-compatible / HuggingFace-compatible endpoint â”€â”€
        self.custom_model_url = custom_model_url
        self.custom_model_auth = custom_model_auth
        self.custom_model = custom_model or "custom-re-model"
        self.custom_rotator = KeyRotator([custom_model_auth or "custom"], label="CustomModel")

        # ── Shared state ──
        self.max_tokens = max_tokens
        self.temperature = temperature
        self.total_requests = 0
        self.total_tokens_used = 0
        self._on_event = None
        self.force_provider = None  # Set to "ollama", "groq", "openrouter", etc. to lock in
        
        # Determine order of fallback. 
        self.provider_order = provider_order or ["groq", "wisgate", "openrouter", "samba"]
        if self.custom_model_url and "custom" not in self.provider_order:
            self.provider_order = ["custom"] + list(self.provider_order)
        self._active_provider = self.provider_order[0]

    def set_event_handler(self, handler):
        self._on_event = handler
        self.groq_rotator.set_event_handler(handler)
        self.wisgate_rotator.set_event_handler(handler)
        self.openrouter_rotator.set_event_handler(handler)
        self.samba_rotator.set_event_handler(handler)
        self.ollama_rotator.set_event_handler(handler)
        self.custom_rotator.set_event_handler(handler)

    def _emit(self, level, msg):
        if self._on_event:
            self._on_event(level, msg)

    @property
    def active_provider(self):
        return self._active_provider

    # ── SambaNova model cycling ───────────────────────────────
    def _samba_current_model(self):
        if not self.samba_models:
            return "DeepSeek-V3.1"
        return self.samba_models[self.samba_model_idx % len(self.samba_models)]

    def _samba_rotate_model(self):
        if self.samba_models:
            old = self._samba_current_model()
            self.samba_model_idx = (self.samba_model_idx + 1) % len(self.samba_models)
            new = self._samba_current_model()
            self._emit("info", f"SambaNova model rotated: {old} → {new}")

    # ── Ollama Helper ──────────────────────────────────────────
    def _ensure_ollama(self):
        """Check if Ollama is running, try to boot if not."""
        import subprocess
        try:
            # Simple ping to check if service is up
            requests.get(self.ollama_url.replace("/chat/completions", "/tags"), timeout=2)
            return True
        except Exception:
            self._emit("info", f"🚀 Ollama not detected. Attempting to auto-boot {self.ollama_model}...")
            try:
                # Launch in background. 
                # On Windows, we use CREATE_NO_WINDOW to keep it stealthy
                subprocess.Popen(
                    ["ollama", "run", self.ollama_model],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0)
                )
                time.sleep(5) # Give it a head start
                return True
            except Exception as e:
                self._emit("error", f"Failed to boot Ollama: {e}")
                return False

    # ── Provider-agnostic request ─────────────────────────────
    def _do_request(self, provider, key, model, url, messages, mt, temp):
        """Fire a single chat completion request. Returns (ok, content, usage) or raises."""
        headers = {
            "Authorization": f"Bearer {key}",
            "Content-Type": "application/json",
        }
        if provider == "ollama":
            headers = {"Content-Type": "application/json"}
        if provider == "custom" and self.custom_model_auth:
            headers["Authorization"] = f"Bearer {self.custom_model_auth}"
        
        # Transformer for providers that don't support 'system' role properly in OpenAI-compatible mode
        final_messages = messages

        # Clamp max_tokens to provider-specific limits
        clamped_mt = min(mt, PROVIDER_MAX_TOKENS.get(provider, mt))

        if provider == "custom" and url and ("/models/" in url or "huggingface" in url.lower()):
            prompt = "\n".join(f"{m.get('role', 'user')}: {m.get('content', '')}" for m in final_messages)
            payload = {
                "inputs": prompt,
                "parameters": {
                    "max_new_tokens": clamped_mt,
                    "temperature": temp,
                    "return_full_text": False,
                },
            }
        else:
            payload = {
                "model": model,
                "messages": final_messages,
                "max_tokens": clamped_mt,
                "temperature": temp,
            }
        resp = requests.post(url, headers=headers, json=payload, timeout=120, verify=False)
        return resp

    def _parse_response_data(self, data):
        """Normalize OpenAI-compatible and HuggingFace-style responses."""
        if isinstance(data, dict) and data.get("choices"):
            usage = data.get("usage", {})
            content = data["choices"][0].get("message", {}).get("content")
            if content is None:
                content = data["choices"][0].get("text", "")
            return content, usage
        if isinstance(data, list) and data:
            first = data[0]
            if isinstance(first, dict):
                return first.get("generated_text", first.get("summary_text", "")), {}
            return str(first), {}
        if isinstance(data, dict):
            return data.get("generated_text", data.get("text", "")), data.get("usage", {})
        return str(data), {}

    # ── Main entry point ──────────────────────────────────────
    def chat(self, messages, max_tokens=None, temperature=None):
        """Send chat completion. Returns (content_str, usage_dict).

        Strategy
        --------
        1. Try all Groq keys.
        2. If Groq is exhausted, fail over to WisGate.
        3. If WisGate is exhausted, fail over to SambaNova.
        4. If all are exhausted, wait for recovery.
        """
        mt = max_tokens or self.max_tokens
        temp = temperature if temperature is not None else self.temperature

        for attempt in range(100):
            # ── Forced Provider ───────────────────────────────
            if self.force_provider:
                provider = self.force_provider
                if provider == "ollama":
                    self._ensure_ollama()
                    key = "ollama"
                    model = self.ollama_model
                    url = self.ollama_url
                elif provider == "groq":
                    key = self.groq_rotator.get()
                    model = self.groq_model
                    url = self.groq_url
                elif provider == "wisgate":
                    key = self.wisgate_rotator.get()
                    model = self.wisgate_model
                    url = self.wisgate_url
                elif provider == "openrouter":
                    key = self.openrouter_rotator.get()
                    model = self.openrouter_model
                    url = self.openrouter_url
                elif provider == "custom":
                    key = self.custom_rotator.get()
                    model = self.custom_model
                    url = self.custom_model_url
                else: # samba
                    key = self.samba_rotator.get()
                    model = self._samba_current_model()
                    url = self.samba_url
                
                self._active_provider = provider
                try:
                    resp = self._do_request(provider, key, model, url, messages, mt, temp)
                    if resp.status_code == 200:
                        data = resp.json()
                        content, usage = self._parse_response_data(data)
                        self.total_requests += 1
                        self.total_tokens_used += usage.get("total_tokens", 0)
                        return content, usage
                    else:
                        self._emit("error", f"[{provider.upper()}] HTTP {resp.status_code}: {resp.text[:300]}")
                        time.sleep(5)
                        continue
                except Exception as e:
                    self._emit("error", f"[{provider.upper()}] Error: {e}")
                    time.sleep(5)
                    continue

            # ── Pick provider (Normal Failover) ───────────────
            provider_state = {
                "groq": {"available": not self.groq_rotator.all_on_cooldown(), "keys": self.groq_rotator.keys, "rotator": self.groq_rotator, "model": self.groq_model, "url": self.groq_url},
                "wisgate": {"available": bool(self.wisgate_rotator.keys) and not self.wisgate_rotator.all_on_cooldown(), "keys": self.wisgate_rotator.keys, "rotator": self.wisgate_rotator, "model": self.wisgate_model, "url": self.wisgate_url},
                "openrouter": {"available": bool(self.openrouter_rotator.keys) and not self.openrouter_rotator.all_on_cooldown(), "keys": self.openrouter_rotator.keys, "rotator": self.openrouter_rotator, "model": self.openrouter_model, "url": self.openrouter_url},
                "samba": {"available": bool(self.samba_rotator.keys) and not self.samba_rotator.all_on_cooldown(), "keys": self.samba_rotator.keys, "rotator": self.samba_rotator, "model": lambda: self._samba_current_model(), "url": self.samba_url},
                "ollama": {"available": True, "keys": ["ollama"], "rotator": self.ollama_rotator, "model": self.ollama_model, "url": self.ollama_url, "boot": True},
                "custom": {"available": bool(self.custom_model_url), "keys": self.custom_rotator.keys, "rotator": self.custom_rotator, "model": self.custom_model, "url": self.custom_model_url},
            }

            selected_provider = None
            for p in self.provider_order:
                state = provider_state.get(p)
                if state and state["keys"] and state["available"]:
                    selected_provider = p
                    break

            if not selected_provider:
                active_providers = [p for p in self.provider_order if provider_state.get(p, {}).get("keys")]
                if not active_providers:
                    return "ERROR: No API keys configured for any enabled providers.", {}

                # All active ones exhausted — wait for whoever recovers first
                waits = []
                for p in active_providers:
                    rotator = provider_state[p]["rotator"]
                    if rotator.cooldowns:
                        waits.append(min(rotator.cooldowns.values()) - time.time())
                
                wait = max(0, min(waits)) if waits else 5.0
                self._emit("warning", f"All configured providers on cooldown. Sleeping {wait:.1f}s...")
                time.sleep(wait + 0.5)
                continue

            provider = selected_provider
            state = provider_state[provider]
            
            if state.get("boot"):
                self._ensure_ollama()
                
            key = state["rotator"].get()
            model = state["model"]() if callable(state["model"]) else state["model"]
            url = state["url"]

            if self._active_provider != provider and self._active_provider is not None:
                self._emit("info", f"⚡ Failing over to {provider.capitalize()} ({model})")

            self._active_provider = provider
            rotator = state["rotator"]

            try:
                resp = self._do_request(provider, key, model, url, messages, mt, temp)

                if resp.status_code == 200:
                    data = resp.json()
                    
                    # Dump the raw response to debug log
                    try:
                        with open(os.path.join(os.path.dirname(__file__), "debug_rebuild.log"), "a", encoding="utf-8") as f:
                            f.write(f"\n[GROQ_CLIENT] Raw 200 OK from {provider}: {json.dumps(data, indent=2)}\n")
                    except Exception:
                        pass
                        
                    rotator.advance()
                    self.total_requests += 1
                    content, usage = self._parse_response_data(data)
                    self.total_tokens_used += usage.get("total_tokens", 0)
                    return content, usage

                elif resp.status_code == 429:
                    cd = 600 if provider == "groq" else 5  # Groq: 10min, Others: 5s
                    rotator.mark_rate_limited(key, cd)
                    if provider == "samba":
                        self._samba_rotate_model()
                    continue

                elif resp.status_code == 403:
                    # Insufficient quota / forbidden
                    self._emit("error", f"[{provider.upper()}] HTTP 403: Quota exhausted for key ...{key[-8:]}")
                    rotator.mark_rate_limited(key, 86400) # Disable for 24 hours
                    continue

                elif resp.status_code == 400:
                    err = resp.text[:300]
                    self._emit("error", f"[{provider.upper()}] HTTP 400: {err}")
                    if provider == "samba":
                        # Bad model? Rotate to next one
                        self._samba_rotate_model()
                        rotator.advance()
                        continue
                    # For max_tokens errors, just advance key and retry (clamping will fix it)
                    if "max_tokens" in err:
                        rotator.advance()
                        continue
                    return f"ERROR: 400 Bad Request: {err}", {}

                elif resp.status_code == 422:
                    # SambaNova sometimes returns 422 for unsupported params
                    self._emit("error", f"[{provider.upper()}] HTTP 422: {resp.text[:200]}")
                    if provider == "samba":
                        self._samba_rotate_model()
                        rotator.advance()
                        continue
                    return f"ERROR: 422: {resp.text[:200]}", {}

                else:
                    self._emit("error", f"[{provider.upper()}] HTTP {resp.status_code}: {resp.text[:300]}")
                    rotator.advance()
                    time.sleep(2)
                    continue

            except requests.exceptions.Timeout:
                short = key[-8:] if len(key) > 8 else key
                self._emit("error", f"[{provider.upper()}] Timeout (key ...{short})")
                rotator.advance()
            except Exception as e:
                self._emit("error", f"[{provider.upper()}] Request error: {e}")
                rotator.advance()
                time.sleep(2)

        return "ERROR: All API keys exhausted or max retries (100) reached.", {}

    # ═══ ASYNC SUPPORT ═══

    async def async_chat(self, messages, force_provider=None):
        """Async version of chat() using aiohttp. Same failover logic."""
        try:
            import aiohttp
            import asyncio
        except ImportError:
            # Fallback to sync in a thread
            loop = __import__('asyncio').get_event_loop()
            old_force = self.force_provider
            try:
                if force_provider:
                    self.force_provider = force_provider
                return await loop.run_in_executor(None, self.chat, messages)
            finally:
                self.force_provider = old_force

        for attempt in range(100):
            provider, rotator, url, model, headers, extra = None, None, None, None, {}, {}

            if force_provider:
                provider = force_provider
            else:
                for p in self.provider_order:
                    r = self._get_rotator(p)
                    if r and r.keys and not r.all_on_cooldown():
                        provider = p
                        break
                if not provider:
                    # All on cooldown — find shortest wait
                    min_wait = float('inf')
                    for p in self.provider_order:
                        r = self._get_rotator(p)
                        if r and r.keys:
                            for k in r.keys:
                                w = r.cooldowns.get(k, 0) - time.time()
                                if w < min_wait:
                                    min_wait = w
                                    provider = p
                    if min_wait > 0:
                        await asyncio.sleep(min_wait + 0.5)

            if not provider:
                provider = self.provider_order[0] if self.provider_order else "groq"

            rotator = self._get_rotator(provider)
            if not rotator or not rotator.keys:
                continue

            key = rotator.get()
            url, model, headers, extra = self._build_request(provider, key)
            max_tok = min(self.max_tokens, PROVIDER_MAX_TOKENS.get(provider, 8192))

            body = {
                "model": model,
                "messages": messages,
                "temperature": self.temperature,
                "max_tokens": max_tok,
                **extra
            }

            try:
                timeout = aiohttp.ClientTimeout(total=120)
                async with aiohttp.ClientSession(timeout=timeout) as session:
                    async with session.post(url, json=body, headers=headers, ssl=False) as resp:
                        if resp.status == 200:
                            data = await resp.json()
                            text, usage = self._parse_response_data(data)
                            self._emit("status", f"[{provider.upper()}] ✓ {usage.get('total_tokens', '?')} tokens")
                            return text, usage

                        elif resp.status == 429:
                            cd = self._get_cooldown(provider)
                            rotator.mark_rate_limited(key, cd)
                            if provider == "samba":
                                self._samba_rotate_model()
                            continue

                        elif resp.status == 403:
                            rotator.mark_rate_limited(key, 86400)
                            continue

                        elif resp.status == 400:
                            err = (await resp.text())[:300]
                            if provider == "samba":
                                self._samba_rotate_model()
                                rotator.advance()
                                continue
                            if "max_tokens" in err:
                                rotator.advance()
                                continue
                            return f"ERROR: 400: {err}", {}

                        else:
                            rotator.advance()
                            await asyncio.sleep(2)
                            continue

            except asyncio.TimeoutError:
                rotator.advance()
            except Exception as e:
                self._emit("error", f"[{provider.upper()}] Async error: {e}")
                rotator.advance()
                await asyncio.sleep(2)

        return "ERROR: All API keys exhausted (async).", {}

    def _get_rotator(self, provider):
        """Get the KeyRotator for a provider."""
        return {
            "groq": self.groq_rotator,
            "wisgate": self.wisgate_rotator,
            "openrouter": self.openrouter_rotator,
            "samba": self.samba_rotator,
            "ollama": self.ollama_rotator,
            "custom": self.custom_rotator,
        }.get(provider)

    def _get_cooldown(self, provider):
        """Get cooldown duration for a provider."""
        return {"groq": 600, "samba": 5, "wisgate": 5, "openrouter": 5}.get(provider, 5)

    def _build_request(self, provider, key):
        """Build URL, model, headers, extras for a provider."""
        if provider == "groq":
            return (self.groq_url, self.groq_model,
                    {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, {})
        elif provider == "wisgate":
            return (self.wisgate_url,
                    self.wisgate_model,
                    {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, {})
        elif provider == "openrouter":
            return (self.openrouter_url,
                    self.openrouter_model,
                    {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, {})
        elif provider == "samba":
            return (self.samba_url,
                    self._samba_current_model(),
                    {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, {})
        elif provider == "ollama":
            return (self.ollama_url, self.ollama_model, {"Content-Type": "application/json"}, {})
        elif provider == "custom":
            headers = {"Content-Type": "application/json"}
            if self.custom_model_auth:
                headers["Authorization"] = f"Bearer {self.custom_model_auth}"
            return (self.custom_model_url, self.custom_model, headers, {})
        return (self.groq_url, self.groq_model, {"Authorization": f"Bearer {key}", "Content-Type": "application/json"}, {})
