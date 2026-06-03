"""
IDA-AI MCP Server — Exposes all IDA-AI capabilities as MCP tools for Antigravity.

Usage:
    python -m ida_ai.mcp_server

This creates an MCP server that bridges Antigravity to the running IDA server,
allowing the AI to use IDA tools directly from the Antigravity chat interface.
"""
import json
import sys
import os

# Add parent to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from ida_ai.ida_client import IDAClient
from ida_ai.config import load_config


def create_server():
    """Create and configure the MCP server."""
    try:
        from mcp.server import Server
        from mcp.types import Tool, TextContent
    except ImportError:
        print("ERROR: MCP SDK not installed. Run: pip install mcp", file=sys.stderr)
        sys.exit(1)

    config = load_config()
    ida = IDAClient(
        host=config.get("ida_server_host", "127.0.0.1"),
        port=config.get("ida_server_port", 13370)
    )

    server = Server("ida-ai")

    # ═══ Tool Definitions ═══

    TOOL_DEFS = [
        # Read-only query tools
        ("decompile", "Decompile a function at the given address to pseudocode", {"ea": "Hex address of the function (e.g. '0x140001000')"}),
        ("microcode", "Get P-Code/microcode for a function", {"ea": "Hex address", "maturity": "(optional) Maturity level 1-7, default 7"}),
        ("xrefs_to", "Find all cross-references TO an address (callers)", {"ea": "Hex address"}),
        ("xrefs_from", "Find all cross-references FROM a function (callees)", {"ea": "Hex address"}),
        ("strings_in_func", "Get string literals referenced by a function", {"ea": "Hex address"}),
        ("list_functions", "List all functions in the binary", {"filter": "(optional) Name substring filter"}),
        ("func_info", "Get metadata for a function (size, type, flags)", {"ea": "Hex address"}),
        ("imports", "List all imported functions", {}),
        ("exports", "List all exported functions", {}),
        ("segments", "List all binary segments", {}),
        ("get_function_context", "Get full context: decomp + xrefs + strings in one call", {"ea": "Hex address"}),
        ("get_bytes", "Read raw bytes from the binary", {"ea": "Hex address", "size": "Number of bytes to read"}),
        ("find_gadgets", "Search for ROP gadgets", {"pattern": "(optional) Gadget pattern to search for"}),
        ("search_knowledge", "Search the persistent knowledge base", {"query": "Search query string"}),
        ("get_vtable_info", "Extract C++ vtable pointers", {"ea": "Hex address of vtable"}),
        ("detect_serialization", "Detect protobuf/JSON/flatbuf patterns in a function", {"ea": "Hex address"}),
        ("extract_proto_fields", "Extract protobuf field numbers and wire types", {"ea": "Hex address"}),
        ("scan_rtti", "Scan for C++ RTTI structures", {}),
        ("get_func_hash", "SHA-256 hash of function bytes for diffing", {"ea": "Hex address"}),

        # Write/mutation tools
        ("rename_function", "Rename a function", {"ea": "Hex address", "name": "New function name"}),
        ("rename_local_var", "Rename a local variable in a function", {"ea": "Hex address", "old_name": "Current variable name", "new_name": "New variable name"}),
        ("rename_global", "Rename a global symbol", {"ea": "Hex address", "name": "New name"}),
        ("set_func_type", "Set a function's prototype/signature", {"ea": "Hex address", "type": "C function prototype string"}),
        ("set_lvar_type", "Set a local variable's type", {"ea": "Hex address", "var_name": "Variable name", "type": "C type string"}),
        ("define_struct", "Create a C struct in IDA's type system", {"name": "Struct name", "fields": "C struct body (e.g. 'int x; char* y;')"}),
        ("add_comment", "Add a comment to a function", {"ea": "Hex address", "comment": "Comment text"}),
        ("color_function", "Color-code a function in IDA's graph", {"ea": "Hex address", "color": "BGR hex color (e.g. '0x0000FF' for red)"}),
        ("write_document", "Save markdown documentation to workspace", {"filename": "Output filename", "content": "Markdown content"}),
        ("save_knowledge", "Save a fact to the persistent knowledge base", {"key": "Fact key/name", "value": "Fact content"}),
        ("patch_bytes", "Patch binary bytes directly", {"ea": "Hex address", "bytes": "Hex byte string (e.g. '90 90 90')"}),
        ("generate_frida_hook", "Generate a Frida hook script", {"ea": "Hex address"}),
        ("reconstruct_class", "Reconstruct a C++ class from vtable", {"ea": "Hex address of vtable"}),
        ("reconstruct_schema", "Build .proto/JSON schema from field data", {"ea": "Hex address"}),
    ]

    @server.list_tools()
    async def list_tools():
        tools = []
        for name, desc, params in TOOL_DEFS:
            properties = {}
            required = []
            for pname, pdesc in params.items():
                optional = pdesc.startswith("(optional)")
                properties[pname] = {"type": "string", "description": pdesc}
                if not optional:
                    required.append(pname)

            tools.append(Tool(
                name=f"ida_{name}",
                description=f"[IDA Pro] {desc}",
                inputSchema={
                    "type": "object",
                    "properties": properties,
                    "required": required
                }
            ))

        # Add composite tools
        tools.append(Tool(
            name="ida_ask_agent",
            description="[IDA-AI Agent] Ask the autonomous RE agent a question. It will analyze the binary and respond.",
            inputSchema={
                "type": "object",
                "properties": {
                    "question": {"type": "string", "description": "Your reverse engineering question"},
                    "max_turns": {"type": "integer", "description": "Max agent loop iterations (default 25)"}
                },
                "required": ["question"]
            }
        ))

        tools.append(Tool(
            name="ida_batch",
            description="[IDA Pro] Execute multiple IDA tools in a single batch call for efficiency",
            inputSchema={
                "type": "object",
                "properties": {
                    "commands": {
                        "type": "array",
                        "description": "Array of {tool, params} objects",
                        "items": {
                            "type": "object",
                            "properties": {
                                "tool": {"type": "string"},
                                "params": {"type": "object"}
                            }
                        }
                    }
                },
                "required": ["commands"]
            }
        ))

        return tools

    @server.call_tool()
    async def call_tool(name, arguments):
        try:
            # Handle the agent question tool
            if name == "ida_ask_agent":
                from ida_ai.groq_client import GroqClient
                from ida_ai.agent import Agent

                groq = GroqClient(
                    keys=config.get("groq_api_keys", []),
                    model=config.get("model", "meta-llama/llama-4-scout-17b-16e-instruct"),
                    url=config.get("groq_url", "https://api.groq.com/openai/v1/chat/completions"),
                    max_tokens=config.get("max_tokens", 8192),
                    temperature=config.get("temperature", 0.3),
                    samba_keys=config.get("samba_api_keys", []),
                    samba_models=config.get("samba_models", []),
                    wisgate_keys=config.get("wisgate_api_keys", []),
                    openrouter_keys=config.get("openrouter_api_keys", []),
                    provider_order=config.get("provider_order", ["openrouter", "groq", "wisgate", "samba"]),
                )
                agent = Agent(groq, ida, max_turns=arguments.get("max_turns", 25))
                agent.autonomous = True
                for evt in ["thinking", "commands", "results", "summary", "final_answer", "status", "error"]:
                    agent.on(evt, lambda *a: None)

                result = agent.chat(arguments["question"])
                # Extract the final summary
                try:
                    obj = json.loads(result) if result else {}
                    text = obj.get("summary", result) if isinstance(obj, dict) else str(result)
                except Exception:
                    text = str(result)

                return [TextContent(type="text", text=text or "Agent completed with no output.")]

            # Handle batch tool
            if name == "ida_batch":
                commands = arguments.get("commands", [])
                results = ida.execute_batch(commands)
                return [TextContent(type="text", text=json.dumps(results, indent=2, default=str))]

            # Handle direct IDA tools — strip "ida_" prefix
            tool_name = name[4:] if name.startswith("ida_") else name

            # Convert hex string params to proper format
            params = dict(arguments)
            for key in ["ea"]:
                if key in params and isinstance(params[key], str):
                    try:
                        params[key] = int(params[key], 0)
                    except (ValueError, TypeError):
                        pass

            result = ida.execute(tool_name, params)
            res_data = result.get("result", result) if isinstance(result, dict) else result

            if isinstance(res_data, (dict, list)):
                text = json.dumps(res_data, indent=2, default=str)
            else:
                text = str(res_data)

            # Truncate very long results
            if len(text) > 15000:
                text = text[:15000] + "\n\n... [truncated]"

            return [TextContent(type="text", text=text)]

        except Exception as e:
            return [TextContent(type="text", text=f"ERROR: {e}")]

    return server


async def main():
    from mcp.server.stdio import stdio_server
    server = create_server()
    async with stdio_server() as (read_stream, write_stream):
        await server.run(read_stream, write_stream, server.create_initialization_options())


if __name__ == "__main__":
    import asyncio
    asyncio.run(main())
