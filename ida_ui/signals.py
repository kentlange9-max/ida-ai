"""Qt signals for thread-safe UI updates."""
try:
    from PyQt5 import QtCore
except ImportError:
    try:
        from PySide6 import QtCore
    except ImportError:
        from PySide2 import QtCore


class WorkerSignals(QtCore.QObject):
    thinking = QtCore.pyqtSignal(str)
    commands = QtCore.pyqtSignal(list)
    results = QtCore.pyqtSignal(list)
    summary = QtCore.pyqtSignal(str)
    final_answer = QtCore.pyqtSignal(str)
    status = QtCore.pyqtSignal(str)
    error = QtCore.pyqtSignal(str)
    done = QtCore.pyqtSignal()
    # Swarm-specific
    swarm_update = QtCore.pyqtSignal(dict)  # worker_id -> status dict
    swarm_progress = QtCore.pyqtSignal(int, int)  # done, total
