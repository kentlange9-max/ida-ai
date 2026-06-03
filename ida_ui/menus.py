"""
Context menu hooks — adds IDA-AI actions to right-click menus
in pseudocode and disassembly views.
"""
import idaapi
import ida_kernwin
import ida_hexrays


class IdaAiContextMenuHooks(ida_kernwin.UI_Hooks):
    def __init__(self, form_instance):
        super(IdaAiContextMenuHooks, self).__init__()
        self.form = form_instance

    def finish_populating_widget_popup(self, widget, popup):
        wt = ida_kernwin.get_widget_type(widget)
        if wt not in (ida_kernwin.BWN_PSEUDOCODE, ida_kernwin.BWN_DISASM):
            return

        actions = [
            ("Analyze this function", "analyze"),
            ("Explain logic in detail", "explain"),
            ("Analyze callers (xrefs to)", "xrefs"),
            ("Hunt for vulnerabilities", "vuln_hunt"),
            ("What-If impact analysis", "whatif_ctx"),
            ("Generate Frida hook", "frida"),
            ("Detect serialization", "serialize"),
            ("Reconstruct class (RTTI)", "class_recon"),
        ]
        for label, action_type in actions:
            ida_kernwin.attach_dynamic_action_to_popup(
                widget, popup,
                ida_kernwin.action_desc_t(
                    None, label,
                    self.MenuHandler(self.form, action_type),
                    None, None, -1
                ),
                "IDA-AI/"
            )

    class MenuHandler(ida_kernwin.action_handler_t):
        def __init__(self, form_instance, action_type):
            super().__init__()
            self.form = form_instance
            self.action_type = action_type

        def activate(self, ctx):
            ea = ida_kernwin.get_screen_ea()
            if ctx.widget_type == ida_kernwin.BWN_PSEUDOCODE:
                vu = ida_hexrays.get_widget_vdui(ctx.widget)
                if vu and vu.cfunc:
                    ea = vu.cfunc.entry_ea

            func = idaapi.get_func(ea)
            if not func:
                idaapi.msg("No function at current address.\n")
                return 1

            target_ea = func.start_ea
            name = idaapi.get_func_name(target_ea)

            prompts = {
                "analyze": f"Please analyze {name} at {target_ea:#x}",
                "explain": f"Please explain the purpose and internal logic of {name} at {target_ea:#x} in extreme detail.",
                "xrefs": f"Please find what calls {name} at {target_ea:#x} and analyze its context.",
                "frida": f"Please generate a Frida hook for {name} at {target_ea:#x} using generate_frida_hook.",
                "serialize": f"Please run detect_serialization on {name} at {target_ea:#x} and analyze the results.",
                "class_recon": f"Please run reconstruct_class on the vtable at {target_ea:#x} and define structs for it.",
                "whatif_ctx": f"whatif force {name} at {target_ea:#x} to always return 1",
            }

            if self.action_type == "vuln_hunt":
                prompt = (
                    f"HUNTER MODE TARGET: Analyze `{name}` at `{target_ea:#x}`. "
                    "Focus on Taint Analysis and Exploit Primitive Discovery. "
                    "Look for memcpy/strcpy overflows, integer wraps, use-after-free. "
                    "If vuln found, use 'color_function' with '0x0000FF'. "
                    "Set done=true when analyzed."
                )
                self.form.agent.reset()
                self.form.agent.autonomous = True
                self.form.agent.max_turns = 30
            elif self.action_type == "whatif_ctx":
                prompt = prompts["whatif_ctx"]
            else:
                prompt = prompts.get(self.action_type, f"Analyze {name} at {target_ea:#x}")

            try:
                ida_kernwin.activate_widget(self.form.parent, True)
            except Exception:
                pass
            self.form.send_message(prompt)
            return 1

        def update(self, ctx):
            return ida_kernwin.AST_ENABLE_ALWAYS
