"""IDA-AI Prompt Template Manager — binary-type-aware system prompt overlays.

Jinja2 is optional. Falls back to simple {{var}} substitution if unavailable.
"""

import os
import re

try:
    from jinja2 import Environment, BaseLoader
    JINJA2_AVAILABLE = True
except ImportError:
    JINJA2_AVAILABLE = False


# ═══ BINARY TYPE DETECTION HINTS ═══

BINARY_TYPE_HINTS = {
    "kernel_driver": [
        "ntoskrnl", "hal.dll", "DriverEntry", "IoCreateDevice", "IoDeleteDevice",
        "IoAttachDevice", "DRIVER_OBJECT", "DEVICE_OBJECT", "IRP_MJ_", "KeBugCheck",
        "ExAllocatePool", "ObReferenceObject", "ZwQuerySystemInformation",
        "PsLookupProcessByProcessId", ".sys",
    ],
    "game_engine": [
        "UnrealEngine", "UObject", "UWorld", "AActor", "UFunction",
        "Unity", "UnityEngine", "MonoBehaviour",
        "godot", "GDScript", "Node3D",
        "DirectX", "D3D11", "D3D12", "D3DCompile",
        "XAUDIO", "OpenGL", "Vulkan", "glCreateShader", "vkCreateDevice",
        "PhysX", "Havok", "Bullet",
    ],
    "malware": [
        "VirtualAlloc", "VirtualAllocEx", "WriteProcessMemory", "ReadProcessMemory",
        "CreateRemoteThread", "NtCreateThreadEx",
        "IsDebuggerPresent", "CheckRemoteDebuggerPresent", "NtQueryInformationProcess",
        "NtUnmapViewOfSection", "ZwUnmapViewOfSection",
        "RegSetValueEx", "RegOpenKeyEx",
        "WinExec", "ShellExecute", "URLDownloadToFile",
        "CryptEncrypt", "CryptDecrypt",
        "WSAStartup", "connect", "send", "recv",
        "FindFirstFile", "FindNextFile",
    ],
    "embedded": [
        "RTOS", "FreeRTOS", "vTaskCreate", "xQueueCreate", "xSemaphoreCreate",
        "VxWorks", "uCOS", "ThreadX", "CMSIS",
        "__aeabi", "__thumb", "__arm",
        "ARM", "MIPS", "RISC-V", "AVR", "PIC",
        "GPIO", "UART", "SPI", "I2C", "PWM", "ADC",
        "flash_write", "eeprom_write",
        "bootloader", "firmware",
    ],
}

# ═══ DEFAULT TEMPLATE OVERLAYS ═══
# These are APPENDED on top of the real system_prompt.md content.
# They add mode-specific behavioral directives without replacing anything.

DEFAULT_TEMPLATE_OVERLAYS = {
    "generic": "",  # No overlay — just the base system prompt

    "kernel_driver": """

## Kernel Driver Analysis Mode

You are analyzing a **Windows kernel driver** (.sys). Adjust your analysis strategy accordingly:

### Kernel-Specific Priorities
1. **DriverEntry**: Always start here. Understand what device objects are created, what IRP dispatch handlers are registered, and what callbacks (IoCreateSymbolicLink, KeRegisterBugCheckCallback, etc.) are installed.
2. **IRP Dispatch Handlers**: Analyze `IRP_MJ_READ`, `IRP_MJ_WRITE`, `IRP_MJ_DEVICE_CONTROL`, `IRP_MJ_CREATE`, `IRP_MJ_CLOSE`. These are user-kernel bridges and prime vulnerability surfaces.
3. **IOCTL Codes**: Decode IOCTL codes from `DeviceIoControl` -> `IRP_MJ_DEVICE_CONTROL` dispatch. Format: `CTL_CODE(DeviceType, Function, Method, Access)`.
4. **Kernel Objects**: Identify usage of `EPROCESS`, `ETHREAD`, `MDL`, `KSPIN_LOCK`, `KMUTEX`, `KEVENT` and comment their roles.
5. **Pool Allocations**: Note `ExAllocatePool`/`ExAllocatePoolWithTag` tag values — these identify the subsystem.
6. **Privilege Escalation Surfaces**: Look for token manipulation (`PsReferencePrimaryToken`, `SeAssignSecurity`), arbitrary kernel writes, and arbitrary physical memory read/write.

### Naming Conventions
- Prefix renamed functions with `Drv_` for driver-internal routines (e.g., `Drv_HandleReadIrp`)
- IOCTL handler functions: `Ioctl_0x{code:08X}_{description}`
- Use IDA struct definitions for common kernel types: `_IRP`, `_IO_STACK_LOCATION`, `_DRIVER_OBJECT`
""",

    "game_engine": """

## Game Engine Analysis Mode

You are analyzing a **game engine binary**. Tailor your approach for engine-specific patterns:

### Engine-Specific Priorities
1. **Object Hierarchy**: Identify the root object class (UObject/MonoBehaviour/Node). Reconstruct the vtable hierarchy using `scan_rtti` and `reconstruct_class`.
2. **Reflection System**: Game engines typically embed type metadata. Look for strings like class names, property names, and function signatures in data sections.
3. **Tick / Update Loop**: Find the main game loop (`Tick`, `Update`, `FixedUpdate`). This anchors the entire execution graph.
4. **Asset Loading**: Trace file I/O from asset load requests to in-memory representations. Identify asset format parsers (mesh, texture, audio).
5. **Networking**: If multiplayer, identify the replication system. Look for `RPCInvoke`, `NetSerialize`, or similar.
6. **Anti-Cheat Hooks**: Note integrity check callbacks, memory scan routines, or driver communications.

### Naming Conventions
- Engine classes: `CMyClass` (C prefix) or preserve original RTTI names if available
- Manager singletons: `g_` prefix for global instances (e.g., `g_AudioManager`)
- Event handlers: `On_` prefix (e.g., `On_PlayerDeath`)
""",

    "malware": """

## Malware Analysis Mode

You are analyzing a **potentially malicious binary**. Apply a threat-intelligence focused lens:

### Malware Analysis Priorities
1. **Anti-Analysis Detection**: Immediately check for `IsDebuggerPresent`, timing checks (`GetTickCount` delta), CPUID tricks, VM detection (registry keys, process names like `vboxservice.exe`). Color these functions Red.
2. **Persistence Mechanisms**: Look for registry `Run` key writes, scheduled task creation, service installation, DLL hijacking setups.
3. **C2 Communication**: Trace network calls (`WSAConnect`, `HttpSendRequest`, `InternetOpen`). Decode any encoded/encrypted C2 URLs or IPs embedded in the binary.
4. **Payload Staging**: Identify loader stubs that allocate RWX memory, copy shellcode, and jump to it. Trace the full decryption/decompression chain.
5. **Process Injection**: Document injection techniques (CreateRemoteThread, APC injection, process hollowing, reflective DLL injection).
6. **Crypto**: If strings/data appear encrypted, identify the cipher (XOR, RC4, AES-ECB are common). Use `get_bytes` to extract keys/IVs.
7. **Indicators of Compromise**: Extract all hardcoded IPs, domains, registry keys, mutex names, and file paths. Save each as a `save_knowledge` fact.

### Naming Conventions
- Malicious functions: prefix with `Mal_` (e.g., `Mal_InjectPayload`, `Mal_DecryptC2Config`)
- Anti-analysis stubs: prefix with `Anti_` (e.g., `Anti_DetectVM`)
- C2 handlers: prefix with `C2_` (e.g., `C2_SendBeacon`)

### YARA Generation
At the end of analysis, synthesize a YARA rule capturing unique byte sequences, string artifacts, and import patterns identified.
""",

    "embedded": """

## Embedded Firmware Analysis Mode

You are analyzing **embedded firmware** (bare-metal or RTOS-based):

### Embedded Analysis Priorities
1. **Startup Sequence**: Find the reset vector / entry point. Trace BSS zeroing, data segment initialization, clock/PLL setup, and peripheral init.
2. **RTOS Task Map**: If an RTOS is present, enumerate all task creation calls (`xTaskCreate`, `OSTaskCreate`). Build a task inventory with stack sizes and priorities.
3. **Peripheral Drivers**: Identify HAL layers for UART, SPI, I2C, GPIO, ADC. Rename low-level register access wrappers clearly (e.g., `UART1_SendByte`).
4. **Protocol Stacks**: Look for lwIP, uIP, or custom TCP/IP stacks. Identify packet parsers and their input buffers.
5. **Bootloader Boundaries**: If the image includes a bootloader + application, identify the handoff point and any signature verification.
6. **Memory Map**: Document flash regions, RAM regions, MMIO base addresses. Use `define_struct` for MMIO register blocks.
7. **Vulnerability Patterns**: Embedded firmware often has no ASLR/NX. Look for:
   - Fixed-size stack buffers receiving unbounded UART/network input
   - Direct memory-mapped I/O writes without bounds checking
   - Unvalidated firmware update payloads

### Naming Conventions
- Hardware abstraction: `HAL_` prefix (e.g., `HAL_UART_Transmit`)
- RTOS tasks: `Task_` prefix (e.g., `Task_NetworkHandler`)
- ISR handlers: `ISR_` prefix (e.g., `ISR_UART1_RxCplt`)
- MMIO structs: Device name (e.g., `struct USART_Regs`)
""",
}


class PromptTemplateManager:
    """Manages binary-type-aware system prompt overlays for REAPER.

    Templates ADD to the base system_prompt.md rather than replacing it.
    Supports Jinja2 if available, falls back to simple {{var}} substitution.
    """

    def __init__(self, template_dir=None, config=None):
        self.template_dir = template_dir or os.path.expanduser("~/.ida_ai/prompts")
        self.config = config or {}
        # name -> overlay string (appended on top of base; NOT a full replacement)
        self._overlays = dict(DEFAULT_TEMPLATE_OVERLAYS)
        self._base_prompt = None  # cached content of system_prompt.md
        self._load_user_templates()

    # ── Base Prompt Loading ────────────────────────────────────────────────

    def _find_system_prompt(self):
        """Locate system_prompt.md relative to this file or the project root."""
        candidates = [
            os.path.join(os.path.dirname(os.path.dirname(__file__)), "system_prompt.md"),
            os.path.join(os.path.dirname(__file__), "..", "system_prompt.md"),
            os.path.join(os.getcwd(), "system_prompt.md"),
        ]
        for path in candidates:
            norm = os.path.normpath(path)
            if os.path.exists(norm):
                return norm
        return None

    def _get_base_prompt(self):
        """Load and cache the base system_prompt.md content."""
        if self._base_prompt is not None:
            return self._base_prompt

        path = self._find_system_prompt()
        if path:
            try:
                with open(path, "r", encoding="utf-8") as f:
                    self._base_prompt = f.read()
                return self._base_prompt
            except Exception:
                pass

        # Minimal fallback if file can't be loaded
        self._base_prompt = (
            "You are REAPER, an autonomous reverse engineering AI agent operating inside "
            "IDA Pro via the IDA-AI Bridge. Respond with JSON: "
            "{\"thoughts\": \"...\", \"commands\": [...], \"done\": false, \"summary\": \"...\"}"
        )
        return self._base_prompt

    # ── User Template Loading ──────────────────────────────────────────────

    def _load_user_templates(self):
        """Load any .md overlay files from template_dir.

        Expected layout:
            ~/.ida_ai/prompts/kernel_driver/overlay.md
            ~/.ida_ai/prompts/custom_name/overlay.md
        Any .md file at the root of template_dir is also loaded as an overlay
        named by its stem (e.g. my_overlay.md -> "my_overlay").
        """
        if not os.path.isdir(self.template_dir):
            return

        try:
            for entry in os.listdir(self.template_dir):
                subdir = os.path.join(self.template_dir, entry)
                if os.path.isdir(subdir):
                    # Check for overlay.md or prompt.md inside the subdir
                    for candidate_name in ["overlay.md", "prompt.md"]:
                        candidate = os.path.join(subdir, candidate_name)
                        if os.path.exists(candidate):
                            try:
                                with open(candidate, "r", encoding="utf-8") as f:
                                    self._overlays[entry] = f.read()
                            except Exception:
                                pass
                            break
                elif entry.endswith(".md") and os.path.isfile(subdir):
                    # Root .md files — stem becomes the template name
                    name = entry[:-3]
                    try:
                        with open(subdir, "r", encoding="utf-8") as f:
                            self._overlays[name] = f.read()
                    except Exception:
                        pass
        except Exception:
            pass

    # ── Binary Type Detection ──────────────────────────────────────────────

    def detect_binary_type(self, ida_client):
        """Heuristically detect binary type from IDA info, imports, and exports.

        Returns one of: "kernel_driver", "game_engine", "malware", "embedded", "generic".
        """
        scores = {t: 0 for t in BINARY_TYPE_HINTS}

        # Check IDA info (arch, OS, file name)
        try:
            info = ida_client.get_info()
            file_name = str(info.get("file", "")).lower()
            os_name = str(info.get("os", "")).lower()
            arch = str(info.get("arch", "")).lower()

            if file_name.endswith(".sys") or "driver" in file_name:
                scores["kernel_driver"] += 5
            if "arm" in arch or "mips" in arch or "avr" in arch or "risc" in arch:
                scores["embedded"] += 3
            if "linux" in os_name or "rtos" in os_name:
                scores["embedded"] += 2
        except Exception:
            pass

        # Check imports
        try:
            result = ida_client.execute("imports", {})
            raw = result.get("result", result) if isinstance(result, dict) else result
            import_text = ""
            if isinstance(raw, dict):
                for mod, funcs in raw.items():
                    import_text += " " + str(mod) + " "
                    if isinstance(funcs, list):
                        import_text += " ".join(str(f) for f in funcs)
            elif isinstance(raw, str):
                import_text = raw

            for binary_type, hints in BINARY_TYPE_HINTS.items():
                for hint in hints:
                    if hint.lower() in import_text.lower():
                        scores[binary_type] += 2
        except Exception:
            pass

        # Check exports (higher weight — export names are more specific)
        try:
            result = ida_client.execute("exports", {})
            raw = result.get("result", result) if isinstance(result, dict) else result
            export_text = str(raw) if raw else ""
            for binary_type, hints in BINARY_TYPE_HINTS.items():
                for hint in hints:
                    if hint.lower() in export_text.lower():
                        scores[binary_type] += 3
        except Exception:
            pass

        best = max(scores, key=lambda k: scores[k])
        if scores[best] == 0:
            return "generic"
        return best

    # ── Template Access ────────────────────────────────────────────────────

    def get_overlay(self, binary_type="generic"):
        """Return the overlay string for a binary type."""
        return self._overlays.get(binary_type, self._overlays.get("generic", ""))

    def list_templates(self):
        """Return list of available template/overlay names."""
        return sorted(self._overlays.keys())

    # ── Rendering ─────────────────────────────────────────────────────────

    def render(self, template_str, context):
        """Render a template string against a context dict.

        Uses Jinja2 if available, otherwise {{var}} substitution.
        """
        if not context:
            return template_str

        if JINJA2_AVAILABLE:
            try:
                env = Environment(loader=BaseLoader(), keep_trailing_newline=True)
                tmpl = env.from_string(template_str)
                return tmpl.render(**context)
            except Exception:
                pass  # Fall through to simple substitution

        # Simple {{var}} -> context[var] substitution
        def _replace(m):
            key = m.group(1).strip()
            return str(context.get(key, m.group(0)))

        return re.sub(r'\{\{\s*(\w+)\s*\}\}', _replace, template_str)

    # ── Full System Prompt Assembly ────────────────────────────────────────

    def get_system_prompt(self, binary_type="generic", context=None):
        """Build a fully rendered system prompt for the given binary type.

        Result is: <base system_prompt.md> + <binary-type-specific overlay>

        Args:
            binary_type: One of the known binary types or "generic".
            context: Optional dict of extra variables to substitute in the overlay.

        Returns:
            str: Complete system prompt ready to pass to the LLM.
        """
        base = self._get_base_prompt()
        overlay = self.get_overlay(binary_type)

        if overlay:
            rendered_overlay = self.render(overlay, context or {})
            return base + "\n" + rendered_overlay
        return base

    def get_system_prompt_for_client(self, ida_client, context=None):
        """Auto-detect binary type from IDA and return the appropriate system prompt.

        Combines detect_binary_type + get_system_prompt in one call.

        Args:
            ida_client: IDAClient instance used for heuristic detection.
            context: Optional extra template context dict.

        Returns:
            tuple: (system_prompt_str, detected_binary_type)
        """
        binary_type = self.detect_binary_type(ida_client)
        prompt = self.get_system_prompt(binary_type, context)
        return prompt, binary_type
