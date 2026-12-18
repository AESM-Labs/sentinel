"""Capture's own log file: rotated so it can't grow without end, and crashes land in it."""

import logging
import os
import subprocess
import sys

from capture_service import capture

ROOT = os.path.join(os.path.dirname(__file__), "..")


def test_the_log_rotates_and_keeps_three_old_files(tmp_path, monkeypatch):
    monkeypatch.setattr(capture, "LOG_MAX_BYTES", 2_000)
    path = tmp_path / "logs" / "capture.log"  # the folder is made if missing
    handler = capture.log_file_handler(str(path))
    logger = logging.getLogger("test-capture-rotation")
    logger.propagate = False
    logger.addHandler(handler)
    try:
        for i in range(200):
            logger.warning("redis unavailable, retrying in 5s... %d", i)
    finally:
        logger.removeHandler(handler)
        handler.close()

    names = sorted(p.name for p in path.parent.iterdir())
    assert names == ["capture.log", "capture.log.1", "capture.log.2", "capture.log.3"]
    assert all(p.stat().st_size <= 2_000 for p in path.parent.iterdir())
    assert "retrying in 5s... 199" in path.read_text()


def _run_capture_import(env_extra, code):
    env = {**os.environ, **env_extra}
    return subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {ROOT!r}); from capture_service import capture; {code}"],
        env=env, capture_output=True, text=True, timeout=60,
    )


def test_a_crash_is_written_to_the_log_file(tmp_path):
    path = tmp_path / "capture.log"
    result = _run_capture_import({"CAPTURE_LOG_FILE": str(path)}, "capture.log.info('started'); raise RuntimeError('boom')")
    assert result.returncode != 0
    text = path.read_text()
    assert "[capture] INFO started" in text
    assert "CRITICAL capture stopped" in text and "RuntimeError: boom" in text
    assert "boom" not in result.stderr  # it went to the file, not to launchd's


def test_without_a_log_file_it_logs_to_the_terminal(tmp_path):
    env = {k: v for k, v in os.environ.items() if k != "CAPTURE_LOG_FILE"}
    result = subprocess.run(
        [sys.executable, "-c", f"import sys; sys.path.insert(0, {ROOT!r}); from capture_service import capture; capture.log.info('hello')"],
        env=env, capture_output=True, text=True, timeout=60, cwd=tmp_path,
    )
    assert "[capture] INFO hello" in result.stderr
    assert not list(tmp_path.iterdir())
