"""T-083: one writer at a time for `doh-apply` and `doh-restore`, through an exclusive lock file.

The same code path runs on macOS (`fcntl.flock`) and Windows (`msvcrt.locking`).

Owner: SV-Client · Task: T-083
"""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from ogk_agent.platform.fake.writer_lock import FakeWriterLock
from ogk_agent.platform.ports import DohBusyError, WriterLock
from ogk_agent.platform.windows.writer_lock import FileWriterLock


def test_t083_the_lock_file_is_created_inside_the_data_directory_only_when_acquired(tmp_path: Path) -> None:
    folder = tmp_path / "data"
    lock = FileWriterLock(folder)
    assert not folder.exists()  # creating the object does no file work
    with lock.acquire():
        assert (folder / "doh.lock").is_file()
    assert (folder / "doh.lock").is_file()  # never deleted, so two processes cannot lock two different files


def test_t083_a_second_acquisition_fails_fast_with_a_fixed_code(tmp_path: Path) -> None:
    first, second = FileWriterLock(tmp_path), FileWriterLock(tmp_path)
    with first.acquire():
        with pytest.raises(DohBusyError) as raised:
            with second.acquire():
                pytest.fail("the second writer must not get in")
        assert str(raised.value) == "doh_apply_busy"
        assert str(tmp_path) not in str(raised.value)


def test_t083_the_lock_can_be_taken_again_after_release_and_after_an_error(tmp_path: Path) -> None:
    lock = FileWriterLock(tmp_path)
    with lock.acquire():
        pass
    with pytest.raises(RuntimeError, match="boom"), lock.acquire():
        raise RuntimeError("boom")
    with lock.acquire():
        pass


def test_t083_the_same_object_can_not_be_entered_twice_at_once(tmp_path: Path) -> None:
    lock = FileWriterLock(tmp_path)
    with lock.acquire(), pytest.raises(DohBusyError), lock.acquire():
        pytest.fail("a nested acquisition must fail")


def test_t083_another_process_cannot_enter_while_this_one_holds_the_lock(tmp_path: Path) -> None:
    code = (
        "import sys\n"
        "from pathlib import Path\n"
        "from ogk_agent.platform.ports import DohBusyError\n"
        "from ogk_agent.platform.windows.writer_lock import FileWriterLock\n"
        "try:\n"
        "    with FileWriterLock(Path(sys.argv[1])).acquire():\n"
        "        print('entered')\n"
        "except DohBusyError as error:\n"
        "    print(error)\n"
    )
    env = {**os.environ, "PYTHONPATH": os.pathsep.join(sys.path)}

    def child() -> str:
        done = subprocess.run(
            [sys.executable, "-c", code, str(tmp_path)], env=env, capture_output=True, text=True, timeout=60, check=True
        )
        return done.stdout.strip()

    with FileWriterLock(tmp_path).acquire():
        assert child() == "doh_apply_busy"
    assert child() == "entered"


def test_t083_the_fake_lock_behaves_like_the_real_one() -> None:
    lock: WriterLock = FakeWriterLock()
    with lock.acquire(), pytest.raises(DohBusyError, match=r"^doh_apply_busy$"), lock.acquire():
        pytest.fail("a nested acquisition must fail")
    with lock.acquire():
        pass
    assert isinstance(lock, FakeWriterLock) and lock.acquisitions == 2 and lock.held is False
