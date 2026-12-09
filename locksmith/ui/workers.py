"""Run blocking work off the UI thread with progress and cancellation."""
from __future__ import annotations

import threading
import traceback
from collections.abc import Callable

from PySide6.QtCore import Qt, QThread, Signal, Slot

from ..core.errors import CancelledError, LocksmithError


class Task(QThread):
    progress = Signal(float, str)
    succeeded = Signal(object)
    failed = Signal(str, str)
    cancelled = Signal()
    _live: set[Task] = set()

    def __init__(self, fn: Callable, parent=None):
        # Python owns the thread until its finished event (via _live); don't leave
        # a finished C++ child on a page or delete a still-referenced Qt wrapper.
        super().__init__()
        self.fn = fn
        self.callbacks = {}
        self.cancel_event = threading.Event()
        Task._live.add(self)
        # A QThread object lives on its creator's thread. Explicitly queued slots
        # keep both arbitrary Python callbacks and their final decref on that thread.
        queued = Qt.ConnectionType.QueuedConnection
        self.progress.connect(self._progress, queued)
        self.succeeded.connect(self._success, queued)
        self.failed.connect(self._failure, queued)
        self.cancelled.connect(self._cancelled, queued)
        self.finished.connect(self._dispose, queued)

    def _call(self, key, *args):
        if callback := self.callbacks.get(key):
            callback(*args)

    @Slot(float, str)
    def _progress(self, fraction, stage):
        self._call('progress', fraction, stage)

    @Slot(object)
    def _success(self, result):
        self._call('done', result)

    @Slot(str, str)
    def _failure(self, message, kind):
        self._call('error', message, kind)

    @Slot()
    def _cancelled(self):
        self._call('cancel')

    @Slot()
    def _dispose(self):
        self.callbacks.clear()
        self.fn = None
        Task._live.discard(self)

    def report(self, fraction: float | None, stage: str):
        self.progress.emit(-1.0 if fraction is None else float(fraction), stage)

    def cancel(self):
        self.cancel_event.set()

    def run(self):
        try:
            result = self.fn(self.report, self.cancel_event)
        except CancelledError:
            self.cancelled.emit()
        except LocksmithError as e:
            self.failed.emit(str(e), type(e).__name__)
        except PermissionError as e:
            self.failed.emit(f"Permission denied: {e.filename or e}", "PermissionError")
        except OSError as e:
            where = f" ({e.filename})" if e.filename else ""
            self.failed.emit((e.strerror or str(e)) + where, "OSError")
        except Exception as e:  # noqa: BLE001
            traceback.print_exc()
            self.failed.emit(f"Unexpected error: {e}", type(e).__name__)
        else:
            self.succeeded.emit(result)


def run_task(fn: Callable, on_done=None, on_error=None, on_progress=None, on_cancel=None,
             parent=None) -> Task:
    t = Task(fn, parent)
    t.callbacks.update(done=on_done, error=on_error, progress=on_progress, cancel=on_cancel)
    t.start()
    return t
