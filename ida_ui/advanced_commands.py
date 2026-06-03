"""
Advanced command handlers for new features:
- Sanitize (clean decompiler output)
- SIMD Lifter (AVX/SSE to readable math)
- JNI Mapper (native stubs to Java signatures)
- Exploit Sketch (pwntools skeleton generator)
- Anti-Analysis Bypass (neutralize debug checks)
- Strings Cluster (AI-categorized string grouping)
- RE Progress Dashboard
- YARA Lab (rule generation)
"""
import json
import threading


def cmd_sanitize(form, cmd, rest, args):
    """Rewrite decompiler pseudocode into clean idiomatic C."""
    ea = rest.strip() if rest else None
    if not ea:
        # Use current screen EA
        try:
            import ida_kernwin
            ea = hex(ida_kernwin.get_screen_ea())
        except Exception:
            form.signals.error.emit("Usage: sanitize &lt;ea&gt; or navigate to a function first")
            form.signals.done.emit()
            return

    form.signals.status.emit(f"<b>[SANITIZE]</b> Cleaning decompiler output at {ea}...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 15
    prompt = (
        f"SANITIZER MODE: Decompile the function at `{ea}` and rewrite its pseudocode into "
        "clean, idiomatic C/C++. Specifically:\n"
        "1. Replace IDA artifacts like BYTE1(x), HIDWORD(x), __high, _QWORD casts with readable equivalents\n"
        "2. Convert SIMD intrinsics (_mm_xor_si128, etc.) into simple loop equivalents where possible\n"
        "3. Replace magic numbers with named constants where you can identify them\n"
        "4. Use proper variable names based on usage context\n"
        "5. Add brief comments explaining non-obvious logic\n"
        "6. Do NOT change the actual logic — preserve exact behavior\n"
        "7. Output the cleaned code using write_document with filename 'sanitized_<funcname>.c'\n"
        "8. Also apply renames/retypes to the actual IDB using rename_local_var and set_lvar_type\n"
        "Set done=true when complete."
    )
    form.agent.chat(prompt)


def cmd_simd_lift(form, cmd, rest, args):
    """Lift SIMD/AVX/SSE instructions into readable math."""
    ea = rest.strip() if rest else None
    if not ea:
        try:
            import ida_kernwin
            ea = hex(ida_kernwin.get_screen_ea())
        except Exception:
            form.signals.error.emit("Usage: simd &lt;ea&gt;")
            form.signals.done.emit()
            return

    form.signals.status.emit(f"<b>[SIMD LIFTER]</b> Analyzing SIMD at {ea}...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 20
    prompt = (
        f"SIMD LIFTER MODE: Analyze the function at `{ea}` focusing on SIMD/SSE/AVX instructions.\n"
        "1. Decompile the function and identify all SIMD operations\n"
        "2. For each SIMD block, explain what it does in plain math:\n"
        "   - e.g. '_mm_xor_si128(a, b)' → 'XOR 128-bit blocks: result = plaintext ^ round_key'\n"
        "   - e.g. '_mm_aesenc_si128' → 'AES encryption round'\n"
        "3. Identify the overall algorithm (AES? ChaCha20? Custom cipher?)\n"
        "4. Write a 'lifted' version in plain C using loops and basic operations\n"
        "5. Save with write_document as 'simd_lifted_<funcname>.md'\n"
        "6. Add IDA comments on each SIMD instruction explaining the operation\n"
        "Set done=true when complete."
    )
    form.agent.chat(prompt)


def cmd_jni_map(form, cmd, rest, args):
    """Map JNI native stubs to Java method signatures."""
    form.signals.status.emit("<b>[JNI MAPPER]</b> Scanning for JNI methods...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 50
    prompt = (
        "JNI METHOD MAPPER MODE: Systematically map all JNI native methods in this binary.\n"
        "1. Search for 'JNI_OnLoad' or 'RegisterNatives' calls to find the registration table\n"
        "2. For each registered method, extract: Java class name, method name, signature\n"
        "3. Cross-reference with the native function implementations\n"
        "4. Rename each native function to match its Java signature (e.g. Java_com_spotify_Player_nativePlay)\n"
        "5. If RegisterNatives isn't found, scan exports for Java_ prefixed functions\n"
        "6. Also look for env->FindClass, env->GetMethodID patterns to map callbacks\n"
        "7. Build a complete JNI bridge map and save with write_document as 'jni_method_map.md'\n"
        "8. Apply all renames to the IDB\n"
        "Set done=true when the full JNI interface is mapped."
    )
    form.agent.chat(prompt)


def cmd_exploit_sketch(form, cmd, rest, args):
    """Generate pwntools exploit skeleton for a vulnerability."""
    target = rest.strip() if rest else None
    if not target:
        form.signals.error.emit("Usage: exploit &lt;function_name_or_ea&gt; or describe the vuln")
        form.signals.done.emit()
        return

    form.signals.status.emit(f"<b>[EXPLOIT SKETCH]</b> Generating skeleton for: {target}")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 30
    prompt = (
        f"EXPLOIT SKETCH MODE: Generate a pwntools exploit skeleton for: '{target}'\n"
        "1. Decompile the target function and identify the vulnerability type\n"
        "2. Use find_gadgets to locate useful ROP gadgets if needed\n"
        "3. Calculate buffer sizes, offsets, and padding from the stack frame\n"
        "4. Generate a complete pwntools Python script including:\n"
        "   - from pwn import *\n"
        "   - Correct target binary/remote setup\n"
        "   - Payload construction with proper offsets\n"
        "   - ROP chain if applicable\n"
        "   - Comments explaining each step\n"
        "5. Save the exploit script with write_document as 'exploit_<funcname>.py'\n"
        "6. Also generate a brief vulnerability report\n"
        "Set done=true when complete."
    )
    form.agent.chat(prompt)


def cmd_bypass(form, cmd, rest, args):
    """Scan and neutralize anti-analysis checks."""
    form.signals.status.emit("<b>[ANTI-ANALYSIS BYPASS]</b> Scanning for debug checks...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 40
    prompt = (
        "ANTI-ANALYSIS NEUTRALIZER MODE: Find and patch all anti-debugging/anti-analysis checks.\n"
        "1. Search imports for: IsDebuggerPresent, NtQueryInformationProcess, CheckRemoteDebuggerPresent,\n"
        "   ptrace, getppid, /proc/self/status reads, timing checks (rdtsc, GetTickCount)\n"
        "2. Search strings for: 'debugger', 'frida', 'xposed', 'substrate', 'magisk',\n"
        "   '/proc/self/maps', '/proc/self/cmdline', 'gdb', 'lldb', 'strace'\n"
        "3. For each check found:\n"
        "   a. Decompile the function containing it\n"
        "   b. Identify the exact branch that triggers on detection\n"
        "   c. Generate the patch bytes to neutralize it (NOP the check or force the 'clean' branch)\n"
        "   d. Apply the patch using patch_bytes\n"
        "   e. Add a comment: '[REAPER] Anti-analysis check neutralized'\n"
        "   f. Color the function orange (0x0080FF) to mark it as patched\n"
        "4. Also check for:\n"
        "   - Integrity/checksum verification loops (CRC32 on .text section)\n"
        "   - Package name enumeration (common on Android)\n"
        "   - Certificate pinning checks\n"
        "5. Save a full bypass report with write_document as 'anti_analysis_report.md'\n"
        "Set done=true when all checks are neutralized."
    )
    form.agent.chat(prompt)


def cmd_strings_cluster(form, cmd, rest, args):
    """AI-powered string clustering by category."""
    form.signals.status.emit("<b>[STRING CLUSTERS]</b> Fetching and categorizing strings...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 30
    prompt = (
        "STRING CLUSTERING MODE: Categorize all strings in this binary into logical groups.\n"
        "1. Use the 'imports' and string search capabilities to gather all string references\n"
        "2. Cluster them into categories like:\n"
        "   - Network/Protocol (URLs, IPs, HTTP headers, API endpoints)\n"
        "   - Crypto (key names, algorithm identifiers, cipher constants)\n"
        "   - Error/Debug (error messages, log format strings, assert messages)\n"
        "   - File I/O (file paths, extensions, directory names)\n"
        "   - UI/Localization (user-visible text, menu labels)\n"
        "   - SQL/Database (queries, table names, column names)\n"
        "   - Registry/Config (registry keys, config file paths, env vars)\n"
        "   - Obfuscated/Suspicious (base64, hex blobs, encrypted strings)\n"
        "3. For each category, list the functions that reference those strings\n"
        "4. Identify the most 'interesting' strings (potential keys, passwords, hidden features)\n"
        "5. Save the clustered analysis with write_document as 'string_clusters.md'\n"
        "Set done=true when complete."
    )
    form.agent.chat(prompt)


def cmd_progress(form, cmd, rest, args):
    """RE Progress Dashboard — coverage, complexity, dead code."""
    form.signals.status.emit("<b>[RE PROGRESS]</b> Computing binary coverage...")
    try:
        funcs = form.ida.execute("list_functions", {})
        if isinstance(funcs, dict) and "result" in funcs:
            funcs = funcs["result"]

        total = len(funcs)
        named = [f for f in funcs if not f.get("name", "").startswith("sub_")]
        unnamed = total - len(named)
        pct = (len(named) / total * 100) if total > 0 else 0

        # Size analysis
        sizes = [f.get("size", 0) for f in funcs]
        avg_size = sum(sizes) / len(sizes) if sizes else 0
        large_funcs = [f for f in funcs if f.get("size", 0) > avg_size * 5]

        html = (
            f"<hr><b style='color:#e94560;'>━━━ RE Progress Dashboard ━━━</b><br><br>"
            f"<b style='color:#4EC9B0;'>📊 Binary Coverage</b><br>"
            f"&nbsp;&nbsp;Total Functions: <b>{total:,}</b><br>"
            f"&nbsp;&nbsp;Named/Analyzed: <b style='color:#6A9955;'>{len(named):,}</b> ({pct:.1f}%)<br>"
            f"&nbsp;&nbsp;Unnamed (sub_): <b style='color:#F44747;'>{unnamed:,}</b> ({100-pct:.1f}%)<br><br>"
            f"<b style='color:#4EC9B0;'>🔥 Complexity Hotspots</b> (functions &gt;{int(avg_size*5)} bytes)<br>"
        )
        for f in sorted(large_funcs, key=lambda x: x.get("size", 0), reverse=True)[:15]:
            html += f"&nbsp;&nbsp;• <b>{f['name']}</b> — {f.get('size', 0):,} bytes<br>"

        html += f"<br><b style='color:#4EC9B0;'>📈 Stats</b><br>"
        html += f"&nbsp;&nbsp;Avg function size: {avg_size:.0f} bytes<br>"
        html += f"&nbsp;&nbsp;Largest: {max(sizes):,} bytes | Smallest: {min(sizes):,} bytes<br>"
        html += "<hr>"

        form.signals.status.emit(html)
    except Exception as e:
        form.signals.error.emit(f"Progress error: {e}")
    form.signals.done.emit()


def cmd_yara_lab(form, cmd, rest, args):
    """Generate YARA rules from current analysis."""
    target = rest.strip() if rest else None
    form.signals.status.emit("<b>[YARA LAB]</b> Generating detection rules...")
    form.agent.reset()
    form.agent.autonomous = True
    form.agent.max_turns = 30
    target_clause = f"Focus on the function/area: '{target}'." if target else "Scan the most interesting functions."
    prompt = (
        f"YARA RULE LABORATORY: Generate detection signatures for this binary. {target_clause}\n"
        "1. Identify unique byte patterns, string constants, and API call sequences\n"
        "2. Generate YARA rules with:\n"
        "   - Descriptive rule names\n"
        "   - Multiple condition strings (at least 3 per rule for accuracy)\n"
        "   - Hex patterns from unique code sequences (use get_bytes)\n"
        "   - String-based conditions from unique literals\n"
        "   - Import-based conditions where applicable\n"
        "3. Also generate Capa-style capability descriptions:\n"
        "   - 'This binary can: encrypt data using AES-256-CBC'\n"
        "   - 'This binary can: exfiltrate data over HTTPS'\n"
        "4. Test each rule mentally for false-positive likelihood\n"
        "5. Save all rules with write_document as 'yara_rules.yar'\n"
        "6. Save capability analysis as 'capa_analysis.md'\n"
        "Set done=true when complete."
    )
    form.agent.chat(prompt)
