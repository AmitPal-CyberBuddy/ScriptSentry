"""Bounded, cancellable subprocess transport for optional scanner engines."""
from __future__ import annotations

import os
import selectors
import signal
import subprocess
import time
from dataclasses import dataclass

MAX_OUTPUT = 16 * 1024 * 1024


@dataclass
class ProcessResult:
    status: str
    stdout: str = ""
    stderr: str = ""
    returncode: int | None = None


def _stop(proc):
    # A parent can exit while descendants still hold pipes or keep scanning.
    # Always reap/kill the group, even when the original leader has exited.
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        elif proc.poll() is None:
            proc.kill()
    except ProcessLookupError:
        pass
    proc.wait()


def run_process(argv, *, timeout=180, cancel_check=None, env=None,
                cwd=None, max_output=MAX_OUTPUT) -> ProcessResult:
    """No shell, no inherited stdin; drain both pipes without unbounded buffers.

    The whole POSIX process group is killed on cancel, timeout or output overflow.
    stdout/stderr are kept separately so diagnostic lines cannot become findings.
    """
    if cancel_check and cancel_check():
        return ProcessResult("canceled")
    try:
        proc = subprocess.Popen(
            list(argv), stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.PIPE, shell=False, env=env, cwd=cwd,
            start_new_session=(os.name == "posix"),
        )
    except OSError as exc:
        return ProcessResult("error", stderr=str(exc)[:1000])
    buffers = {"stdout": bytearray(), "stderr": bytearray()}
    status, size = "complete", 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(proc.stdout, selectors.EVENT_READ, "stdout")
            selector.register(proc.stderr, selectors.EVENT_READ, "stderr")
            while selector.get_map():
                if cancel_check and cancel_check():
                    status = "canceled"
                    break
                if time.monotonic() >= deadline:
                    status = "timeout"
                    break
                for key, _ in selector.select(0.1):
                    chunk = os.read(key.fileobj.fileno(), 65536)
                    if not chunk:
                        selector.unregister(key.fileobj)
                        continue
                    remaining = max(0, max_output - size)
                    buffers[key.data].extend(chunk[:remaining])
                    size += len(chunk)
                    if size > max_output:
                        status = "output_limit"
                        break
                if status != "complete":
                    break
            # Pipes may close before the child exits. Still enforce the deadline.
            while status == "complete" and proc.poll() is None:
                if cancel_check and cancel_check():
                    status = "canceled"
                    break
                if time.monotonic() >= deadline:
                    status = "timeout"
                    break
                time.sleep(0.05)
    finally:
        _stop(proc)
        proc.stdout.close()
        proc.stderr.close()
    if status == "complete" and proc.returncode:
        status = "error"
    return ProcessResult(status, buffers["stdout"].decode("utf-8", "replace"),
                         buffers["stderr"].decode("utf-8", "replace"), proc.returncode)


def engine_environment(home):
    """Do not leak API tokens, cloud credentials, proxy settings or user config.

    Isolated HOME/config also prevents a local nuclei config enabling code,
    headless, workflows or uploads behind the adapter's back.
    """
    env = {key: os.environ[key] for key in ("PATH", "SYSTEMROOT", "WINDIR", "TMPDIR")
           if key in os.environ}
    env.update({"HOME": home, "USERPROFILE": home, "XDG_CONFIG_HOME": home,
                "XDG_CACHE_HOME": home, "LANG": "C.UTF-8", "NO_COLOR": "1",
                "DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"})
    return env
