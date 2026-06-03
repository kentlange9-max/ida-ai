"""
IDA-AI Integrated UI Package
Split across multiple files for maintainability.
Run ida_server.py inside IDA to auto-load this.
"""
import idaapi

_PLUGIN_UI = None
_UI_HOOKS = None

def show_plugin():
    global _PLUGIN_UI, _UI_HOOKS
    from .main_form import IdaAiPluginForm
    from .menus import IdaAiContextMenuHooks

    if _PLUGIN_UI is None:
        _PLUGIN_UI = IdaAiPluginForm()
        _PLUGIN_UI.Show("IDA-AI Chat")
        _UI_HOOKS = IdaAiContextMenuHooks(_PLUGIN_UI)
        _UI_HOOKS.hook()
        idaapi.msg("[IDA-AI] Full-featured Plugin UI loaded.\n")
    else:
        import ida_kernwin
        ida_kernwin.activate_widget(_PLUGIN_UI.GetWidget(), True)
