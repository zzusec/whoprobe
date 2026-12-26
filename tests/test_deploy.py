import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import contextmanager

from deploy import publish


def blob_hash(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


@contextmanager
def working_directory(path):
    previous = Path.cwd()
    os.chdir(path)
    try:
        yield
    finally:
        os.chdir(previous)


class PublishFileTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.source = self.base / "release"
        self.root = self.base / "service"
        (self.source / "static").mkdir(parents=True)
        (self.root / "static").mkdir(parents=True)
        (self.source / "probe.py").write_text("new backend")
        (self.source / "static/app.js").write_text("new frontend")
        (self.root / "probe.py").write_text("old backend")
        (self.root / "static/app.js").write_text("old frontend")

    def test_update_and_restore_files(self):
        known = {
            blob_hash((self.root / "probe.py").read_bytes()),
            blob_hash((self.root / "static/app.js").read_bytes()),
        }
        with working_directory(self.source):
            update = publish.file_update(self.root, known, check=False)
            apply, restore = update
            apply()
            self.assertEqual((self.root / "probe.py").read_text(), "new backend")
            self.assertEqual((self.root / "static/app.js").read_text(), "new frontend")
            restore()

        self.assertEqual((self.root / "probe.py").read_text(), "old backend")
        self.assertEqual((self.root / "static/app.js").read_text(), "old frontend")

    def test_refuses_uncommitted_server_changes(self):
        known = {blob_hash(b"a different committed version")}
        with working_directory(self.source):
            with self.assertRaisesRegex(RuntimeError, "未提交的改动"):
                publish.file_update(self.root, known, check=False)
        self.assertEqual((self.root / "probe.py").read_text(), "old backend")

    def test_check_mode_never_changes_server_files(self):
        known = {
            blob_hash((self.root / "probe.py").read_bytes()),
            blob_hash((self.root / "static/app.js").read_bytes()),
        }
        with working_directory(self.source):
            result = publish.file_update(self.root, known, check=True)
        self.assertIsNone(result)
        self.assertEqual((self.root / "probe.py").read_text(), "old backend")
        self.assertEqual((self.root / "static/app.js").read_text(), "old frontend")


if __name__ == "__main__":
    unittest.main()
