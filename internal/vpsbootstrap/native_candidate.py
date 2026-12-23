# Invoked through the verified SSH session, with exact digest/size/architecture.
# A preview candidate is authorized by the independent digest, NOT a forged
# production signature. No panel command runs here; nothing overwrites a file.
import ctypes
import fcntl
import glob
import hashlib
import json
import os
import platform
import re
import stat
import struct
import sys
import tempfile

PARENT = "/usr/local/bin"
DEST = PARENT + "/rovunet"
JOURNAL = PARENT + "/.rovunet-native-candidate.json"
LOCK = "/run/rovunet-native-candidate"
try:
    mode, expected, size_text, arch = sys.argv[1:]
    size = int(size_text)
    machines = {"amd64": ("x86_64", 62), "arm64": ("aarch64", 183)}
    if (mode not in ("inspect", "upload", "publish")
            or not re.fullmatch(r"[a-f0-9]{64}", expected)
            or not 64 <= size <= 128 * 1024 * 1024 or size_text != str(size)
            or os.geteuid() != 0 or platform.system() != "Linux"
            or platform.machine() != machines[arch][0]):
        raise ValueError("invalid candidate request")
except Exception:
    sys.exit(1)

def reject():
    raise ValueError("unrecognized or unsafe candidate state")

def exists(p):
    return os.path.lexists(p)

def private_dir(p, exact=None):
    info = os.lstat(p)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        reject()
    if exact is not None and stat.S_IMODE(info.st_mode) != exact:
        reject()

def safe_ancestors():
    for path in ("/", "/usr", "/usr/local", PARENT, "/run"):
        private_dir(path)

def require_fresh():
    for path in ("/etc/rovunet", "/etc/slipgate", "/var/lib/rovunet",
                 "/var/lib/rovunet-quota", "/var/lib/slipgate",
                 "/var/lib/slipgate-quota", DEST, DEST + ".bak",
                 PARENT + "/slipgate", PARENT + "/slipgate.bak",
                 PARENT + "/caddy-naive", PARENT + "/.rovunet-install-state.json"):
        if exists(path):
            reject()
    for pat in ("/etc/systemd/system/rovunet-*.service",
                "/etc/systemd/system/rovunet-*.timer",
                "/etc/systemd/system/slipgate-*.service"):
        if glob.glob(pat):
            reject()

def open_regular(path, perms, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or stat.S_IMODE(info.st_mode) != perms or info.st_uid != 0 or info.st_nlink != 1 or info.st_size > limit:
            reject()
        return os.fdopen(fd, "rb"), info
    except BaseException:
        os.close(fd)
        raise

def elf_header(data):
    if len(data) < 64 or data[:6] != b"\x7fELF\x02\x01" or data[6] != 1:
        reject()
    typ, machine = struct.unpack_from("<HH", data, 16)
    if typ not in (2, 3) or machine != machines[arch][1] or data[7] not in (0, 3):
        reject()

def verify_file(path, receipt):
    f, info = open_regular(path, 0o755, size)
    with f:
        if info.st_size != size or info.st_dev != receipt["device"] or info.st_ino != receipt["inode"]:
            reject()
        header = f.read(64)
        elf_header(header)
        h = hashlib.sha256(header)
        for block in iter(lambda: f.read(1024 * 1024), b""):
            h.update(block)
        if h.hexdigest() != expected:
            reject()

def unique(items):
    result = {}
    for key, value in items:
        if key in result:
            reject()
        result[key] = value
    return result

def state():
    safe_ancestors()
    if not exists(JOURNAL):
        require_fresh()
        return "missing", None
    f, _ = open_regular(JOURNAL, 0o600, 2048)
    with f:
        r = json.loads(f.read(2049), object_pairs_hook=unique)
    if set(r) != {"version", "digest", "size", "arch", "stage", "phase", "device", "inode"}:
        reject()
    if r["version"] != 1 or r["digest"] != expected or r["size"] != size or r["arch"] != arch:
        reject()
    if not isinstance(r["stage"], str) or not re.fullmatch(r"\.rovunet-candidate-stage-[A-Za-z0-9_-]+", r["stage"]):
        reject()
    if type(r["device"]) is not int or type(r["inode"]) is not int or r["inode"] <= 0 or r["phase"] not in ("prepared", "committed"):
        reject()
    stage = PARENT + "/" + r["stage"]
    if exists(DEST):
        if exists(stage):
            reject()
        verify_file(DEST, r)
        return ("installed" if r["phase"] == "committed" else "renamed"), r
    if r["phase"] != "prepared":
        reject()
    require_fresh()
    verify_file(stage, r)
    return "staged", r

def sync_dir():
    fd = os.open(PARENT, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def rename_noreplace(src, dst):
    libc = ctypes.CDLL(None, use_errno=True)
    fn = libc.renameat2
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(-100, os.fsencode(src), -100, os.fsencode(dst), 1) != 0:
        reject()

def write_receipt(r, fresh):
    fd, name = tempfile.mkstemp(prefix=".rovunet-candidate-receipt-", dir=PARENT)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(json.dumps(r, sort_keys=True, separators=(",", ":")).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        if fresh:
            rename_noreplace(name, JOURNAL)
        else:
            os.replace(name, JOURNAL)
        sync_dir()
    finally:
        if exists(name):
            os.unlink(name)

def receive():
    fd, name = tempfile.mkstemp(prefix=".rovunet-candidate-stage-", dir=PARENT)
    retain = False
    try:
        with os.fdopen(fd, "wb") as f:
            total = 0
            h = hashlib.sha256()
            header = b""
            while total < size:
                block = sys.stdin.buffer.read(min(1024 * 1024, size - total))
                if not block:
                    reject()
                if len(header) < 64:
                    header += block[:64-len(header)]
                f.write(block)
                total += len(block)
                h.update(block)
            if sys.stdin.buffer.read(1) or h.hexdigest() != expected:
                reject()
            elf_header(header)
            f.flush()
            os.fchmod(f.fileno(), 0o755)
            os.fsync(f.fileno())
            info = os.fstat(f.fileno())
        sync_dir()
        r = dict(version=1, digest=expected, size=size, arch=arch, stage=os.path.basename(name),
                 phase="prepared", device=info.st_dev, inode=info.st_ino)
        # Once the journal publication is attempted, retain the exact inode
        # on ambiguous durability failure. Never recreate a committed binary.
        retain = True
        write_receipt(r, True)
        return r
    finally:
        if not retain and exists(name):
            os.unlink(name)

def install(current, r):
    if current == "staged":
        rename_noreplace(PARENT + "/" + r["stage"], DEST)
        sync_dir()
    elif current != "renamed":
        reject()
    verify_file(DEST, r)
    r["phase"] = "committed"
    write_receipt(r, False)
    print("installed")

try:
    os.umask(0o077)
    current, r = state()
    if mode == "inspect":
        print(current)
    else:
        if not exists(LOCK):
            try:
                os.mkdir(LOCK, 0o700)
            except FileExistsError:
                pass
        private_dir(LOCK, 0o700)
        lockfd = os.open(LOCK, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            fcntl.flock(lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            current, r = state()
            if mode == "upload":
                if current != "missing":
                    reject()
                r = receive()
                install("staged", r)
            else:
                install(current, r)
        finally:
            os.close(lockfd)
except Exception:
    # Never transport paths, credentials, contents or remote stack traces.
    print("candidate delivery refused", file=sys.stderr)
    sys.exit(1)
