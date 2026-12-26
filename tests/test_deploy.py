import hashlib
import os
from pathlib import Path
import tempfile
import unittest
from contextlib import contextmanager
from unittest.mock import patch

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

    def test_wrapper_release_rolls_back_if_bridge_does_not_return(self):
        runner = self.root / "admin_runner.py"
        runner.write_text("server-only wrapper")
        (self.root / "static/index.html").write_text("home")
        (self.source / "static/device.js").write_text("new asset")
        (self.source / "known").write_text("\n".join(map(blob_hash, [b"old backend", b"old frontend"])))
        target = ("custom.service", self.root, 18899, True)
        restarts = []

        def restart(unit, port, app, bridge):
            restarts.append((unit, port, app, bridge))
            self.assertEqual(runner.read_text(), "server-only wrapper")
            if len(restarts) == 1:
                self.assertTrue((self.root / "static/device.js").is_file())
                raise RuntimeError("missing bridge")

        with (working_directory(self.source), patch.object(publish, "service_target", return_value=target),
              patch.object(publish, "check_origin"), patch.object(publish.subprocess, "run"),
              patch.object(publish, "restart", side_effect=restart)):
            with self.assertRaisesRegex(RuntimeError, "missing bridge"):
                publish.main("auto", "publish", "test")
        self.assertEqual(restarts, [("custom.service", 18899, b"new frontend", True),
                                    ("custom.service", 18899, b"old frontend", True)])
        self.assertFalse((self.root / "static/device.js").exists())
        self.assertEqual((self.root / "probe.py").read_text(), "old backend")


class ServiceTargetTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name).resolve()
        self.root = base / "opt/who-probe"
        (self.root / "static").mkdir(parents=True)
        for name in ("admin_runner.py", "probe.py", "static/app.js", "static/index.html"):
            (self.root / name).touch()
        proc = base / "proc/3849344"
        proc.mkdir(parents=True)
        (proc / "cwd").symlink_to(self.root)
        (proc / "cgroup").write_text("0::/system.slice/custom.service\n")
        (proc / "cmdline").write_bytes(b"python3\0" + bytes(self.root / "admin_runner.py") + b"\0")
        self.process = proc
        self.properties = {"MainPID": "3849344", "WorkingDirectory": ""}
        for replacement in (patch.object(publish, "PROC", proc.parent),
                            patch.object(publish, "systemd", side_effect=lambda unit, key: self.properties[key]),
                            patch.object(publish.shutil, "which", return_value="/usr/bin/ss"),
                            patch.object(publish.subprocess, "check_output", return_value='users:(("python3",pid=3849344,fd=22))')):
            replacement.start()
            self.addCleanup(replacement.stop)

    def test_finds_wrapper_without_configured_directory_or_port_arguments(self):
        self.assertEqual(publish.service_target("auto"), ("custom.service", self.root, 18899, True))

    def test_rejects_wrong_unit_or_unrelated_listener(self):
        self.properties["MainPID"] = "1"
        with self.assertRaisesRegex(RuntimeError, "主进程"):
            publish.service_target("auto")
        self.properties["MainPID"] = "3849344"
        (self.process / "cmdline").write_bytes(b"python3\0other.py\0")
        with self.assertRaisesRegex(RuntimeError, "入口"):
            publish.service_target("auto")

    def test_missing_bridge_counts_as_failed_health_check(self):
        with patch.object(publish, "listener", side_effect=lambda port: 3849344 if port == 18899 else None):
            with self.assertRaisesRegex(RuntimeError, "TLS 桥"):
                publish.check_origin("custom.service", 18899, b"new app", True)


if __name__ == "__main__":
    unittest.main()
