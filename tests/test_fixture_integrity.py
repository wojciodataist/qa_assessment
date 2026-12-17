"""The sample logs are fixtures: guard them against accidental edits (DESIGN §10.1)."""

import hashlib
from pathlib import Path

import pytest

DATA = Path(__file__).resolve().parents[1] / "data"

EXPECTED = {
    "webserver.log": ("53aded2edc238eff9ac314ab502322e538df4454e9879925739a5a3f17d7ba1d", 33),
    "auth.log": ("e0329f6d32ec6da3d4dba10e03467ccc2574d87d336f1e616399bb9dc4be7f2d", 12),
}


@pytest.mark.parametrize("name", sorted(EXPECTED))
def test_sample_log_unchanged(name: str) -> None:
    content = (DATA / name).read_bytes()
    sha, lines = EXPECTED[name]
    assert hashlib.sha256(content).hexdigest() == sha
    assert content.count(b"\n") == lines
