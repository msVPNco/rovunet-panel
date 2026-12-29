#!/bin/bash
# Invoked only inside an SSH session whose host and target have been verified.
# RV_KEY is a canonical, public Ed25519 SSH wire blob; no secret is passed.
set -euo pipefail
export PATH=/usr/sbin:/usr/bin:/sbin:/bin LC_ALL=C
umask 077
[[ $EUID -eq 0 && $(uname -s) == Linux ]] || exit 1
python3 - "$RV_KEY" <<'PY'
import base64, fcntl, os, stat, sys, tempfile
ROOT = "/root"
DIR = ROOT + "/.ssh"
FILE = DIR + "/authorized_keys"
MARK = b"rovunet-node-management"
LIMIT = 1024 * 1024
def check(ok):
    if not ok:
        raise ValueError("management key operation refused")
def owned(st, directory=False):
    check(st.st_uid == 0 and not st.st_mode & 0o077 and
          (stat.S_ISDIR(st.st_mode) if directory else (stat.S_ISREG(st.st_mode) and st.st_nlink == 1)))
def read_file():
    try:
        fd = os.open(FILE, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None, b""
    with os.fdopen(fd, "rb") as f:
        st = os.fstat(f.fileno())
        owned(st)
        check(st.st_size <= LIMIT)
        data = f.read(LIMIT+1)
        check(len(data) <= LIMIT and b"\x00" not in data)
        return st, data
def same_file(a, b):
    if a is None or b is None:
        return a is None and b is None
    return (a.st_dev, a.st_ino, a.st_size, a.st_mtime_ns, a.st_ctime_ns) == (b.st_dev, b.st_ino, b.st_size, b.st_mtime_ns, b.st_ctime_ns)
try:
    blob = sys.argv[1].encode("ascii")
    wire = base64.b64decode(blob, validate=True)
    check(base64.b64encode(wire) == blob and len(wire) == 51 and
          wire[:19] == b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20")
    line = b'restrict,command="/usr/local/bin/rovunet nodes agent" ssh-ed25519 ' + blob + b" " + MARK
    owned(os.lstat(ROOT), True)
    try:
        os.mkdir(DIR, 0o700)
    except FileExistsError:
        pass
    owned(os.lstat(DIR), True)
    lock = os.open(DIR + "/.rovunet-management.lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        owned(os.fstat(lock))
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        prev, data = read_file()
        matches = [x for x in data.splitlines() if blob in x.split() or MARK in x.split()]
        if matches:
            check(matches == [line])
            print("already-installed")
            sys.exit(0)
        updated = data + (b"\n" if data and not data.endswith(b"\n") else b"") + line + b"\n"
        check(len(updated) <= LIMIT)
        fd, tmp = tempfile.mkstemp(prefix=".rv-authorized-keys-", dir=DIR)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(updated)
                f.flush()
                os.fsync(f.fileno())
            # Refuse a concurrent edit detected since the initial read.
            curr, current = read_file()
            check(same_file(prev, curr) and data == current)
            os.replace(tmp, FILE)
            d = os.open(DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
            try:
                os.fsync(d)
            finally:
                os.close(d)
        finally:
            if os.path.lexists(tmp):
                os.unlink(tmp)
        print("installed")
    finally:
        os.close(lock)
except Exception:
    print("restricted management key refused or failed", file=sys.stderr)
    sys.exit(1)
PY
