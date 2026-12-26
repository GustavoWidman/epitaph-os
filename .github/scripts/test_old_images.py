"""Check which files of which releases are deleted."""

from contextlib import redirect_stdout
import io
import json
import unittest
from unittest import mock

import old_images

ARCHIVES = ["epitaph-x86_64.tar.gz", "epitaph-x86_64.tar.gz.sha256"]
IMAGES = sorted(old_images.NAMES)


def release(number, tag, names, draft=False):
    assets = [{"id": number * 100 + at, "name": name} for at, name in enumerate(names)]
    return {"tag_name": tag, "draft": draft, "assets": assets}


class OldImages(unittest.TestCase):
    def deleted(self, releases, tag="v0.10.0", options=("--delete",)):
        """The numbers of the files that a run deletes. The API gives the
        releases on pages of two."""
        calls = []

        def api(*arguments):
            if arguments[0] == "--method":
                self.assertEqual(arguments[1], "DELETE")
                calls.append(int(arguments[2].removeprefix("repos/o/r/releases/assets/")))
                return ""
            return json.dumps([releases[at : at + 2] for at in range(0, len(releases), 2)])

        with mock.patch.object(old_images, "api", api), redirect_stdout(io.StringIO()):
            old_images.main("o/r", tag, *options)
        return calls

    def test_only_the_images_of_releases_before(self):
        near = ["epitaph-run-x86_64.img", "my-epitaph-run-x86_64.img.zst", "epitaph-run-riscv64.img.zst"]
        releases = [
            release(1, "v0.11.0", IMAGES),
            release(2, "v0.10.0", ARCHIVES + IMAGES),
            release(3, "v0.9.1", ARCHIVES + IMAGES),
            release(4, "v0.9.0", ARCHIVES + near),
            release(5, "v0.8.0", IMAGES[:1]),
            release(6, "v0.7.0", IMAGES, draft=True),
            release(7, "nightly", IMAGES),
        ]
        self.assertEqual(self.deleted(releases), [302, 303, 304, 305, 500])
        self.assertEqual(self.deleted(releases, options=()), [])

    def test_nothing_before_the_release_is_out(self):
        before = release(3, "v0.9.1", IMAGES)
        for newest in (
            release(2, "v0.10.0", IMAGES, draft=True),
            release(2, "v0.10.0", ARCHIVES),
            release(2, "v0.10.0", IMAGES[1:]),
            release(2, "v0.10.1", IMAGES),
        ):
            with self.assertRaises(SystemExit):
                self.deleted([newest, before])


if __name__ == "__main__":
    unittest.main()
