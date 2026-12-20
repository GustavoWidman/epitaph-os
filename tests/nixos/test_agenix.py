import tempfile
import unittest
from pathlib import Path

from nixos.agenix import compile_agenix, mode


def plan(**changes):
    secret = dict(name="db", file="/nix/store/x-db.age", path="/run/agenix/db",
                  symlink=True, mode="0400", uid=0, gid=0)
    return dict(mount=dict(device="none", mountPoint="/run/agenix.d", fsType="tmpfs",
                           options=["nodev", "nosuid", "mode=0751", "noswap"]),
                age="/nix/store/x-age/bin/age", identities=["/etc/ssh/ssh_host_ed25519_key"],
                secretsDir="/run/agenix", locale="C.UTF-8", keys=96,
                secrets=[dict(secret, **changes)])


class Agenix(unittest.TestCase):
    def test_modes(self):
        with tempfile.TemporaryDirectory() as name:
            probe = Path(name) / "probe"
            for text, expected in (("0440", 0o440), ("600", 0o600), ("u+w", 0o600),
                                   ("g+r", 0o440), ("a=r", 0o444), ("u-r", 0)):
                self.assertEqual(mode(text, probe), expected, text)

    def test_paths(self):
        with tempfile.TemporaryDirectory() as name:
            probe = Path(name) / "probe"
            compiled = compile_agenix(plan(mode="u+w", path="/var/lib/db"), ["/srv"], probe)
            self.assertEqual(compiled["secrets"][0]["mode"], 0o600)
            for changes, late in ((dict(path="/srv/db"), ["/srv"]), (dict(path="relative"), []),
                                  (dict(name="../db"), []), (dict(name="/db"), []),
                                  (dict(path="/var/../db"), [])):
                with self.assertRaises(ValueError, msg=changes):
                    compile_agenix(plan(**changes), late, probe)
            with self.assertRaisesRegex(ValueError, "identity .* mounted only after activation"):
                compile_agenix(plan(), ["/etc/ssh"], probe)


if __name__ == "__main__":
    unittest.main()
