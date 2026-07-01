import os
import tempfile

from shadowai_watch.monitoring.inotify_watcher import InotifyWatcher


class TestInotifyWatcher:
    def test_create_and_close(self):
        w = InotifyWatcher()
        assert w.watch_count == 0
        w.close()

    def test_add_watch(self):
        w = InotifyWatcher()
        try:
            wd = w.add_watch("/tmp")
            assert wd is not None
            assert w.watch_count == 1
        finally:
            w.close()

    def test_duplicate_watch(self):
        w = InotifyWatcher()
        try:
            wd1 = w.add_watch("/tmp")
            wd2 = w.add_watch("/tmp")
            assert wd1 == wd2
            assert w.watch_count == 1
        finally:
            w.close()

    def test_detect_file_create(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            w = InotifyWatcher()
            try:
                w.add_watch(tmpdir)

                # Create a file
                test_file = os.path.join(tmpdir, "test.txt")
                with open(test_file, "w") as f:
                    f.write("hello")

                events = w.read_events()
                assert len(events) > 0
                names = [e.name for e in events]
                assert "test.txt" in names
            finally:
                w.close()

    def test_detect_file_modify(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = os.path.join(tmpdir, "test.txt")
            with open(test_file, "w") as f:
                f.write("initial")

            w = InotifyWatcher()
            try:
                w.add_watch(tmpdir)

                with open(test_file, "w") as f:
                    f.write("modified")

                events = w.read_events()
                assert len(events) > 0
                ops = [e.operation for e in events]
                assert any(op in ("modify", "close_write") for op in ops)
            finally:
                w.close()

    def test_detect_file_delete(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            test_file = os.path.join(tmpdir, "test.txt")
            with open(test_file, "w") as f:
                f.write("to delete")

            w = InotifyWatcher()
            try:
                w.add_watch(tmpdir)
                os.unlink(test_file)

                events = w.read_events()
                assert len(events) > 0
                ops = [e.operation for e in events]
                assert "delete" in ops
            finally:
                w.close()

    def test_recursive_watch(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            sub = os.path.join(tmpdir, "subdir")
            os.makedirs(sub)

            w = InotifyWatcher()
            try:
                count = w.add_watch_recursive(tmpdir, max_depth=2)
                assert count >= 2  # at least tmpdir and subdir
            finally:
                w.close()

    def test_nonexistent_path(self):
        w = InotifyWatcher()
        try:
            wd = w.add_watch("/nonexistent/path/that/doesnt/exist")
            assert wd is None
        finally:
            w.close()
