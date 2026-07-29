# Copyright 2026 Thales
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#  https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

import os
import tempfile

import pytest

from shadowai_watch.monitoring.inotify_watcher import InotifyWatcher


def _inotify_available() -> bool:
    """Return True iff we can install at least one inotify watch on this host.

    Hosts near their `fs.inotify.max_user_watches` limit will fail with ENOSPC
    on `inotify_add_watch`. In that state, none of these tests can pass — skip
    them cleanly rather than reporting a false-positive failure.
    """
    with tempfile.TemporaryDirectory() as tmpdir:
        w = InotifyWatcher()
        try:
            return w.add_watch(tmpdir) is not None
        finally:
            w.close()


@pytest.fixture(autouse=True)
def _skip_when_inotify_saturated():
    if not _inotify_available():
        pytest.skip("host inotify watch limit is saturated")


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
