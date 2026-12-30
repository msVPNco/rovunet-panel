import base64
import datetime as dt
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat

import publish_from_panel as publisher
import v2


class PanelDonations(unittest.TestCase):
    def setUp(self):
        tree = tempfile.TemporaryDirectory()
        self.addCleanup(tree.cleanup)
        self.directory = Path(tree.name)
        self.root = self.directory / "catalog"
        (self.root / "configs").mkdir(parents=True)
        self.signer = Ed25519PrivateKey.generate()
        self.pin = self.signer.public_key().public_bytes_raw()
        self.now = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)
        self.created = (self.now - dt.timedelta(days=1)).isoformat()
        self.key = bytes(range(32))
        self.key_file = self.directory / "key"
        self.key_file.write_bytes(self.key)
        self.key_file.chmod(0o600)
        self.settings = {"encryption_key": str(self.key_file), "key_id": "synthetic"}
        self.first = "a" * 32
        self.second = "b" * 32
        self.item = {"id": "test", "link": "vless://synthetic@example.invalid:443?security=tls"}
        envelope = v2.encrypt_one(self.item, self.first, self.created, None, "synthetic", self.key)
        (self.root / "configs" / (envelope["id"] + ".json")).write_bytes(v2.json_bytes(envelope))
        entries = v2.build_catalog(self.root)
        entries[0].update(used_bytes=57, usage_at=(self.now - dt.timedelta(minutes=1)).isoformat())
        raw = v2.json_bytes({
            "version": 2, "generated_at": (self.now - dt.timedelta(seconds=3)).isoformat(), "entries": entries,
        })
        (self.root / "catalog.json").write_bytes(raw)
        (self.root / "catalog.sig").write_bytes(base64.b64encode(self.signer.sign(raw)))
        self.candidate = self.directory / "candidate.json"
        self.candidate.write_text(json.dumps({
            "version": 1, "kind": "rovunet-donation", "donation_id": self.second,
            "created_at": self.created, "quota_gb": 50, "expires_at": None, "items": [self.item],
        }))
        self.candidate.chmod(0o600)

    def usage(self):
        return {"version": 1, "sampled_at": self.now.isoformat(), "donations": [
            {"donation_id": self.second, "created_at": self.created, "used_bytes": 0, "status": "active"},
        ]}

    def update(self, candidate, usage):
        return publisher.update_catalog(self.root, self.settings, candidate, usage, self.signer, self.now, self.pin)

    def entries(self):
        result, _ = publisher.old_index(self.root, self.now, self.pin)
        return {entry["donation_id"]: entry for entry in result.values()}

    def test_signed_donation_preserves_other_server_usage_and_is_idempotent(self):
        self.assertTrue(self.update(self.candidate, self.usage()))
        entries = self.entries()
        self.assertEqual(entries[self.first]["used_bytes"], 57)
        item = entries[self.second]
        self.assertEqual(item["quota_gib"], 50)
        self.assertIsNone(item["expires_at"])
        ciphertext = (self.root / item["path"]).read_bytes()
        self.assertNotIn(self.item["link"].encode(), ciphertext)
        self.assertFalse(self.update(self.candidate, self.usage()))
        self.assertEqual(entries, self.entries())

    def test_revoked_candidate_never_passes_publisher(self):
        (self.root / "revoked.json").write_text(json.dumps([self.second]))
        with self.assertRaisesRegex(ValueError, "not present"):
            self.update(self.candidate, self.usage())
        self.assertNotIn(self.second, self.entries())

    @unittest.skipUnless(shutil.which("git"), "requires local Git")
    def test_check_publish_and_retry_on_a_disposable_git_remote(self):
        remote = self.directory / "fixture.git"
        checkout = self.directory / "checkout"
        checkout.mkdir(mode=0o700)

        def git(*args):
            return subprocess.check_output(["git", *args], cwd=checkout, stderr=subprocess.PIPE)

        git("init", "--bare", str(remote))
        git("init", "-b", publisher.BRANCH)
        git("remote", "add", "origin", str(remote))
        shutil.copytree(self.root, checkout / publisher.DEFAULT_CATALOG)
        git("add", "free")
        git("-c", "user.name=Free fixture", "-c", "user.email=fixture@example.invalid",
            "commit", "-m", "Fixture")
        git("push", "origin", f"HEAD:{publisher.REF}")
        before = git("ls-remote", "origin", publisher.REF)

        signer = self.directory / "signer.pem"
        signer.write_bytes(self.signer.private_bytes(Encoding.PEM, PrivateFormat.PKCS8, NoEncryption()))
        signer.chmod(0o600)
        authority = self.directory / "settings.json"
        authority.write_text(json.dumps(dict(self.settings, checkout=str(checkout), signer=str(signer))))
        authority.chmod(0o600)
        panel = self.directory / "panel-fixture"
        panel.write_text("#!/bin/sh\nprintf '%s\\n' '" + json.dumps(self.usage()) + "'\n")
        panel.chmod(0o700)
        argv = ["publish_from_panel", "--config", str(authority), "--panel", str(panel)]
        with patch.object(publisher, "ORIGINS", {str(remote)}):
            with patch("sys.argv", argv + ["--check"]):
                publisher.main()
            self.assertEqual(git("ls-remote", "origin", publisher.REF), before)
            with patch("sys.argv", argv + ["--candidate", str(self.candidate)]):
                publisher.main()
                after = git("ls-remote", "origin", publisher.REF)
                self.assertNotEqual(before, after)
                publisher.main()
                self.assertEqual(git("ls-remote", "origin", publisher.REF), after)
        commit = after.split()[0].decode()
        raw = git("show", f"{commit}:{publisher.DEFAULT_CATALOG}/catalog.json")
        signature = git("show", f"{commit}:{publisher.DEFAULT_CATALOG}/catalog.sig")
        self.signer.public_key().verify(base64.b64decode(signature.strip()), raw)
        self.assertIn(self.second, {entry["donation_id"] for entry in json.loads(raw)["entries"]})

    def test_wrong_signature_rejected_before_publication(self):
        (self.root / "catalog.sig").write_bytes(base64.b64encode(bytes(64)))
        with self.assertRaises(InvalidSignature):
            self.update(self.candidate, self.usage())


if __name__ == "__main__":
    unittest.main()
