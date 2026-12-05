from pathlib import Path

import pytest

from ir_toolkit.detections import run_all
from ir_toolkit.parsers import load_events
from ir_toolkit.sample_data import generate


@pytest.fixture
def log_dir(tmp_path: Path) -> Path:
    directory = tmp_path / "logs"
    generate(directory)
    return directory


@pytest.fixture
def events(log_dir):
    loaded, _ = load_events(log_dir)
    return loaded


@pytest.fixture
def findings(events):
    return run_all(events)
