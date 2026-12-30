#!/usr/bin/env python3
"""Publish a panel donation or synchronize confirmed usage via the configured Git remote."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import tempfile
from types import SimpleNamespace

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import load_pem_private_key

import v2

BRANCH = "feature/free-v2-encrypted-single-configs"
REF = f"refs/heads/{BRANCH}"
ORIGINS = {"https://github.com/msVPNco/rovunet-app.git", "git@github.com:msVPNco/rovunet-app.git"}
PANEL = "/usr/local/bin/rovunet"
CATALOG_DIR = re.compile(r"free/(?:rotation-[0-9]{4}-[0-9]{2}/)?v2")
DEFAULT_CATALOG = "free/rotation-2026-12/v2"


def private(path, limit):
    details = path.lstat()
    if (not stat.S_ISREG(details.st_mode) or details.st_uid != os.geteuid()
            or details.st_mode & 0o077 or not 0 < details.st_size <= limit):
        raise ValueError("publication inputs must be owner-only regular files")
    return path.read_bytes()


def run(args, cwd):
    env = dict(os.environ, GIT_TERMINAL_PROMPT="0",
               GIT_SSH_COMMAND="ssh -o BatchMode=yes -o StrictHostKeyChecking=yes")
    result = subprocess.run(args, cwd=cwd, env=env, capture_output=True, timeout=90)
    if result.returncode:
        # Never echo Git diagnostics containing credentials or configuration.
        raise RuntimeError(f"{Path(args[0]).name} operation failed: {args[1]}")
    return result.stdout


def old_index(root, now, pin):
    def public_file(name, maximum):
        path = root / name
        info = path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_size > maximum:
            raise ValueError("invalid signed catalog file")
        return path.read_bytes()

    raw = public_file("catalog.json", 2 * 1024 * 1024)
    sig = base64.b64decode(public_file("catalog.sig", 4096).strip(), validate=True)
    Ed25519PublicKey.from_public_bytes(pin).verify(sig, raw)
    index = json.loads(raw)
    if index["version"] != 2 or v2.when(index["generated_at"]) > now:
        raise ValueError("unexpected existing catalog version or generation")
    signed = {}
    expired = set()
    for entry in index["entries"]:
        ident = entry["id"]
        path = entry["path"]
        if not v2.ID.fullmatch(ident) or path != f"configs/{ident}.json" or path in signed:
            raise ValueError("invalid or duplicate path in existing signed catalog")
        signed[path] = entry
        deadline = v2.time_window(entry["created_at"], entry["expires_at"])[1]
        if deadline is not None and deadline <= now:
            expired.add(path)
    configs = root / "configs"
    if configs.is_symlink() or (configs.exists() and not configs.is_dir()):
        raise ValueError("invalid catalog configs directory")
    for path in configs.glob("*"):
        relative = f"configs/{path.name}"
        if relative not in signed or path.is_symlink() or not path.is_file() or path.stat().st_size > 200_000:
            raise ValueError("unexpected envelope outside the signed catalog")
        if hashlib.sha256(path.read_bytes()).hexdigest() != signed[relative]["sha256"]:
            raise ValueError("existing envelope differs from the signed hash")
    if any(not (root / path).is_file() for path in set(signed) - expired):
        raise ValueError("existing active envelope is missing")
    return signed, expired


def update_catalog(root, settings, candidate, usage, signer, now, pin):
    signed, expired = old_index(root, now, pin)
    if candidate is not None:
        (root / "configs").mkdir(exist_ok=True)
        donation = json.loads(private(candidate, 1 << 20))
        group, created = donation["donation_id"], donation["created_at"]
        revoked = root / "revoked.json"
        if revoked.is_file() and group in json.loads(revoked.read_text()):
            raise ValueError("donation is not present in the signed result because it was revoked")
        if (donation["kind"] != "rovunet-donation" or donation["expires_at"] is not None
                or donation["quota_gb"] != 50):
            raise ValueError("expected a quota-only panel donation")
        same = [entry for entry in signed.values()
                if entry["donation_id"] == group and entry["created_at"] == created]
        if not same:
            # A renewed donation retires the previous quota period as one group.
            for path, entry in signed.items():
                if entry["donation_id"] == group:
                    (root / path).unlink(missing_ok=True)
            with tempfile.TemporaryDirectory(prefix="new-free-", dir=root.parent) as temp:
                incoming = Path(temp)
                v2.import_feed(SimpleNamespace(
                    input=str(candidate), output=str(incoming), key_file=settings["encryption_key"],
                    key_id=settings["key_id"], donation_id=group, created_at=created, expires_at=None,
                ))
                for path in incoming.glob("*.json"):
                    target = root / "configs" / path.name
                    with target.open("xb") as file:
                        file.write(path.read_bytes())
        if not any(reading["donation_id"] == group and reading["created_at"] == created and
                   reading["status"] == "active" for reading in usage["donations"]):
            raise ValueError("new donation lacks a current active accounting report")

    entries = v2.build_catalog(root)
    for entry in entries:
        previous = signed.get(entry["path"], {})
        if previous.get("sha256") == entry["sha256"]:
            for field in ("used_bytes", "usage_at"):
                if field in previous:
                    entry[field] = previous[field]
    confirmed = {item["path"]: item.get("used_bytes", 0) for item in entries}
    entries = v2.apply_usage(entries, usage, now)
    if any(entry.get("used_bytes", 0) < confirmed[entry["path"]] for entry in entries):
        raise ValueError("confirmed usage cannot decrease during the same period")
    if candidate is not None and not any(
        entry["donation_id"] == group and entry["created_at"] == created for entry in entries
    ):
        raise ValueError("donation is not present in the signed result")
    retained = {entry["path"] for entry in entries}
    for path in (root / "configs").glob("*.json"):
        relative = f"configs/{path.name}"
        if relative not in retained:
            path.unlink()
    # Ignore fresh timestamps alone. Quiet snapshots must not create needless commits.
    def stable(items):
        return [{k: v for k, v in entry.items() if k != "usage_at"} for entry in items]

    if not expired and stable(entries) == stable(signed.values()):
        return False

    original = json.loads((root / "catalog.json").read_bytes())
    if now <= v2.when(original["generated_at"]):
        raise ValueError("wait for a new catalog generation")
    raw = v2.json_bytes({"version": 2, "generated_at": now.isoformat().replace("+00:00", "Z"), "entries": entries})
    signature = signer.sign(raw)
    Ed25519PublicKey.from_public_bytes(pin).verify(signature, raw)
    (root / "catalog.json").write_bytes(raw)
    (root / "catalog.sig").write_bytes(base64.b64encode(signature) + b"\n")
    return True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    operation = parser.add_mutually_exclusive_group(required=True)
    operation.add_argument("--candidate", type=Path)
    operation.add_argument("--sync", action="store_true")
    operation.add_argument("--check", action="store_true")
    parser.add_argument("--panel", default=PANEL)
    parser.add_argument("--config", type=Path, default=Path("/etc/rovunet/free-publish.json"))
    args = parser.parse_args()
    settings = json.loads(private(args.config, 16_384))
    checkout = Path(settings["checkout"])
    # The published catalog determines where apps look. Constrain paths to
    # established Free catalog layouts in the pinned app repository and branch.
    catalog = settings.get("catalog_path", DEFAULT_CATALOG)
    if not CATALOG_DIR.fullmatch(catalog) or not v2.KEY_ID.fullmatch(settings["key_id"]):
        raise ValueError("invalid configured catalog path or key ID")
    # Check the AES file even on retries that already have a signed entry.
    key = private(Path(settings["encryption_key"]), 32)
    if len(key) != 32:
        raise ValueError("invalid encryption key length")
    for path in (checkout, checkout / ".git"):
        info = path.lstat()
        if info.st_uid != os.geteuid() or info.st_mode & 0o022 or not stat.S_ISDIR(info.st_mode):
            raise ValueError("use a dedicated operator-owned Git checkout")
    signer = load_pem_private_key(private(Path(settings["signer"]), 16_384), password=None)
    if not isinstance(signer, Ed25519PrivateKey):
        raise ValueError("use the existing Ed25519 Free catalog signer")
    # The local operator-authorized key is the trust source. The remote
    # catalog never supplies the verifying key. Verify its existing signed
    # history under that identity before accepting either check or publish.
    pin = signer.public_key().public_bytes_raw()
    if "public_key_base64" in settings:
        expected = base64.b64decode(settings["public_key_base64"], validate=True)
        if expected != pin:
            raise ValueError("the Free signer differs from the configured public key")
    fetch_urls = run(["git", "remote", "get-url", "--all", "origin"], checkout).decode().splitlines()
    push_urls = run(["git", "remote", "get-url", "--push", "--all", "origin"], checkout).decode().splitlines()
    if any(len(urls) != 1 or urls[0] not in ORIGINS for urls in (fetch_urls, push_urls)):
        raise ValueError("unexpected catalog remote")
    run(["git", "fetch", "--no-tags", "origin", REF], checkout)
    old = run(["git", "rev-parse", "FETCH_HEAD"], checkout).decode().strip()
    now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
    with tempfile.TemporaryDirectory(prefix="rovunet-free-publish-") as directory:
        tree = Path(directory) / "tree"
        run(["git", "worktree", "add", "--detach", str(tree), old], checkout)
        try:
            root = tree
            for part in Path(catalog).parts:
                root /= part
                if not stat.S_ISDIR(root.lstat().st_mode):
                    raise ValueError("invalid catalog directory")
            if args.check:
                signed, expired = old_index(root, now, pin)
                # Prove we have the AES key matching at least one current
                # envelope of the configured key ID, when one exists.
                active_keys = {entry["key_id"] for path, entry in signed.items() if path not in expired}
                if active_keys and settings["key_id"] not in active_keys:
                    raise ValueError("configured key ID is absent from the active catalog")
                for path, entry in signed.items():
                    if path not in expired and entry["key_id"] == settings["key_id"]:
                        envelope = json.loads((root / path).read_bytes())
                        v2.AESGCM(key).decrypt(base64.b64decode(envelope["nonce"], validate=True),
                                              base64.b64decode(envelope["ciphertext"], validate=True),
                                              v2.associated(envelope))
                        break
                run(["git", "push", "--dry-run", "origin", f"HEAD:{REF}"], tree)
                print("Verified signing inputs and the catalog target.")
                return
            usage = json.loads(run([args.panel, "donation-usage"], checkout))
            if not update_catalog(root, settings, args.candidate, usage, signer, now, pin):
                print("Verified catalog already matches confirmed usage.")
                return
            run(["git", "add", "--", f"{catalog}/catalog.json", f"{catalog}/catalog.sig", f"{catalog}/configs"], tree)
            run(["git", "-c", "user.name=Rovunet Free Publisher",
                 "-c", "user.email=rovunet-free-publisher@users.noreply.github.com",
                 "commit", "-m", "Publish Free catalog and confirmed quota"], tree)
            # A normal fast-forward push refuses concurrent publication.
            run(["git", "push", "origin", f"HEAD:{REF}"], tree)
            print("Published the signed Free catalog.")
        finally:
            run(["git", "worktree", "remove", "--force", str(tree)], checkout)


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Inputs can contain secrets. Report only fixed errors produced here.
        if isinstance(error, RuntimeError) and str(error).startswith(("git operation failed:", "rovunet operation failed:")):
            raise SystemExit(str(error))
        raise SystemExit("Free catalog publication stopped. Check local configuration, signed index and panel accounting.")
