import json
from pathlib import Path
import tempfile
import unittest

from nixos.accounts import check_accounts


class Accounts(unittest.TestCase):
    def test_users_schema(self):
        root = dict(name="root", group="root", uid=0, description="", home="/root", homeMode="0700",
                    createHome=False, isSystemUser=True, autoSubUidGidRange=False, shell=None,
                    password=None, hashedPassword=None, initialPassword=None, initialHashedPassword=None,
                    hashedPasswordFile=None, expires=None, subUidRanges=[dict(startUid=100000, count=10)],
                    subGidRanges=[], extra={"upstream": True})
        shadow = dict(name="shadow", members=[], gid=None)
        data = dict(mutableUsers=True, users=[root], groups=[shadow], extra=None)
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / "users-groups.json"

            def check():
                path.write_text(json.dumps(data))
                check_accounts(path)

            check()
            for row, key, bad in [(data, "users", {}), (shadow, "members", [1]), (root, "uid", True),
                                  (root, "hashedPassword", 3), (root, "isSystemUser", 0),
                                  (root["subUidRanges"][0], "count", 2**32)]:
                with self.subTest(key=key):
                    value = row.pop(key)
                    with self.assertRaisesRegex(ValueError, "missing .*" + key):
                        check()
                    row[key] = bad
                    with self.assertRaisesRegex(ValueError, "unsupported .*" + key):
                        check()
                    row[key] = value
