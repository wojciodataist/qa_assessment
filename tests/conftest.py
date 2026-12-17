from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "data"


@pytest.fixture
def web_lines() -> list[str]:
    return (DATA / "webserver.log").read_text().splitlines()


@pytest.fixture
def auth_lines() -> list[str]:
    return (DATA / "auth.log").read_text().splitlines()
