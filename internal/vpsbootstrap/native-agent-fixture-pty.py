#!/usr/bin/env python3
"""CI-only terminal driver: prove exactly one non-echoed fixture password read."""
import errno
import os
import pty
import select
import signal
import sys
import termios
import time

# Usage: mode, fixture-password-file, then the real CLI and arguments.
mode, path, *argv = sys.argv[1:]
if mode not in ("accept", "reject") or not argv:
    raise SystemExit("invalid fixture PTY invocation")
password = open(path, "rb").read().strip()
if len(password) != 48 or not all(c in b"0123456789abcdef" for c in password):
    raise SystemExit("invalid generated fixture credential")
label = b"VPS root password (not saved): "
pid, fd = pty.fork()
if pid == 0:
    os.execv(argv[0], argv)
output = bytearray()
sent = 0
status = None
try:
    end = time.monotonic() + 55
    while time.monotonic() < end:
        if select.select([fd], [], [], 0.1)[0]:
            try:
                block = os.read(fd, 4096)
            except OSError as e:
                if e.errno != errno.EIO:
                    raise
                break
            if not block:
                break
            output.extend(block)
            if len(output) > 65536 or password in output:
                raise RuntimeError("unexpected terminal output or password echo")
        count = output.count(label)
        if count > 1 or (mode == "reject" and count):
            raise RuntimeError("unexpected password prompt")
        if count == 1 and not sent:
            # The prompt text precedes term.ReadPassword disabling echo.
            # Do not deliver even a synthetic secret until echo is off.
            if not termios.tcgetattr(fd)[3] & termios.ECHO:
                os.write(fd, password + b"\n")
                sent += 1
    while time.monotonic() < end:
        child, raw_status = os.waitpid(pid, os.WNOHANG)
        if child:
            status = raw_status
            break
        time.sleep(0.05)
    if status is None:
        raise RuntimeError("terminal command timed out")
    rc = os.waitstatus_to_exitcode(status)
    if mode == "accept":
        if rc != 0 or sent != 1 or b"dedicated candidate node verified and enrolled:" not in output:
            # Print only fixed, reviewed error categories, never raw terminal
            # output, addresses, identities or credentials. Include the
            # prompt count to distinguish authentication from later checks.
            categories = (
                ("interactive-terminal", b"onboarding requires an interactive terminal"),
                ("coordinator-init", b"initialize the coordinator before onboarding"),
                ("connect", b"cannot reach VPS SSH on port 22"),
                ("host-or-root-auth", b"SSH verification or root authentication failed"),
                ("password-required", b"expected verified password authentication"),
                ("candidate-digest", b"installed candidate digest differs or is untrusted"),
                ("strict-ready", b"candidate is not a dedicated ready strict-quota node"),
                ("node-identity-init", b"candidate node identity initialization refused"),
                ("node-identity", b"invalid candidate node identity"),
                ("node-signing-key", b"invalid candidate signing key"),
                ("signed-readiness", b"candidate signed readiness not proven"),
                ("key-only-enrollment", b"key-only signed enrollment not confirmed"),
                ("management-key-install", b"management key"),
                ("private-state", b"private"),
            )
            stage = next((name for name, marker in categories if marker in output), "unclassified")
            raise RuntimeError(f"actual enrollment did not succeed (stage={stage}, rc={rc}, password prompts={sent})")
    elif rc == 0 or sent != 0 or b"dedicated candidate node verified and enrolled:" in output:
        raise RuntimeError("incorrect host pin was not refused")
    print("actual terminal enrollment:", mode, "password prompts:", sent)
except Exception as exc:
    # Never include terminal output: it may contain fixture credentials.
    print("fixture terminal check failed:", exc, file=sys.stderr)
    raise SystemExit(1)
finally:
    os.close(fd)
    if status is None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        try:
            os.waitpid(pid, 0)
        except ChildProcessError:
            pass
