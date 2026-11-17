"""Compatible logging, linked to the server log by the bridge (call `Journal`).

Reproduces the public names of `ncs.log` for compatibility with NSO packages
(BRIEF-JUR-4); all text is written by the project.

Contract of WP602; bodies written by WP615. Names marked `squelette` raise
`NotImplementedError` with a message ending in `non pris en charge par NOS`."""

import datetime as _datetime
import sys as _sys

from ncs import _pont

__all__ = ["Log", "init_logging", "reopen_logs", "set_log_level"]


class Log(object):
    """Wraps a log object and accepts several arguments, joined into one message.

    The wrapped object provides at least `debug`, `info`, `warning`, `error` or `critical`. With
    `add_timestamp=True`, a date precedes the message. `fatal` calls `critical`; `exception`
    logs the message of the current exception.

    Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02, NSO-PYAPI-LOG-01. See entry `ncs.log`, class `Log`."""

    def __init__(self, logobject, add_timestamp=False):
        self._logobject = logobject
        self._add_timestamp = bool(add_timestamp)

    def _emit(self, level, args):
        message = "".join(str(arg) for arg in args)
        if self._add_timestamp:
            message = _datetime.datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %z ") + message
        method = getattr(self._logobject, level, None)
        if method is not None:
            method(message)
        elif level == "debug":
            return
        else:
            fallback = getattr(self._logobject, "error", None) or getattr(self._logobject, "critical", None)
            if fallback is not None:
                fallback(message)

    def debug(self, *args):
        """Logs at debug level.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02. See entry `ncs.log`, method `Log.debug`."""
        self._emit("debug", args)

    def info(self, *args):
        """Logs at info level.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02. See entry `ncs.log`, method `Log.info`."""
        self._emit("info", args)

    def warning(self, *args):
        """Logs at warning level.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02. See entry `ncs.log`, method `Log.warning`."""
        self._emit("warning", args)

    def error(self, *args):
        """Logs at error level.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02. See entry `ncs.log`, method `Log.error`."""
        self._emit("error", args)

    def critical(self, *args):
        """Logs at critical level.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-02. See entry `ncs.log`, method `Log.critical`."""
        self._emit("critical", args)

    def fatal(self, *args):
        """Synonym of `critical`.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-03. See entry `ncs.log`, method `Log.fatal`."""
        self.critical(*args)

    def exception(self, *args):
        """Logs a message with the current exception.

        Status: J6 (WP615). Exigence : NSO-PYAPI-LOG-03. See entry `ncs.log`, method `Log.exception`."""
        message = "".join(str(arg) for arg in args)
        exception = _sys.exc_info()[1]
        if exception is not None:
            message = (message + " " if message else "") + str(exception)
        method = getattr(self._logobject, "exception", None)
        if method is not None:
            method(message)
        else:
            self._emit("error", (message,))


def init_logging(vmid, log_file, log_level):
    """Initialize logging for a VM.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `init_logging`."""
    raise _pont.unsupported("ncs.log.init_logging")


def set_log_level(vmid, log_level):
    """Set the logging level of a VM.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `set_log_level`."""
    raise _pont.unsupported("ncs.log.set_log_level")


def reopen_logs():
    """Reopen the log files.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `reopen_logs`."""
    raise _pont.unsupported("ncs.log.reopen_logs")


def log_file():
    """Access to the log file.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `log_file`."""
    raise _pont.unsupported("ncs.log.log_file")


def log_format():
    """Access to the log format.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `log_format`."""
    raise _pont.unsupported("ncs.log.log_format")


def log_datefmt():
    """Access to the log date format.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `log_datefmt`."""
    raise _pont.unsupported("ncs.log.log_datefmt")


def log_handler():
    """Access to the log handler.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `log_handler`."""
    raise _pont.unsupported("ncs.log.log_handler")


def mk_log_formatter():
    """Build the log formatter.

    Status: stub. Exigence : NSO-PYAPI-LOG-04. See entry `ncs.log`, function `mk_log_formatter`."""
    raise _pont.unsupported("ncs.log.mk_log_formatter")
