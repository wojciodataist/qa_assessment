"""Input sources (DESIGN §3.2). The extension point for .gz / follow mode later (D-02)."""

from __future__ import annotations

import sys
from collections.abc import Iterator
from dataclasses import dataclass
from pathlib import Path
from typing import BinaryIO, Protocol

STDIN_NAME = "<stdin>"


class InputError(Exception):
    """An input cannot be read at all (missing, unreadable, directory)."""


@dataclass(frozen=True, slots=True)
class RawLine:
    line_no: int
    text: str | None  # None when the line exceeded the length limit (T-16)


class InputSource(Protocol):
    name: str

    def head(self, n: int, max_len: int) -> list[str]:
        """First n non-empty lines (for format detection). Files only; stdin returns []."""
        ...

    def lines(self, max_len: int) -> Iterator[RawLine]: ...


def _decode(raw: bytes) -> str:
    if raw.endswith(b"\n"):
        raw = raw[:-1]
    if raw.endswith(b"\r"):
        raw = raw[:-1]
    return raw.decode("utf-8", errors="replace")


def iter_lines(stream: BinaryIO, max_len: int) -> Iterator[RawLine]:
    """Yield lines with 1-based numbers. Lines longer than max_len bytes are not kept in memory."""
    line_no = 0
    while True:
        chunk = stream.readline(max_len + 1)
        if not chunk:
            return
        line_no += 1
        if len(chunk) > max_len and not chunk.endswith(b"\n"):
            # Too long: discard the rest of the physical line.
            while True:
                rest = stream.readline(max_len + 1)
                if not rest or rest.endswith(b"\n"):
                    break
            yield RawLine(line_no, None)
            continue
        yield RawLine(line_no, _decode(chunk))


class FileSource:
    def __init__(self, path: str) -> None:
        self.name = path
        self._path = Path(path)

    def _open(self) -> BinaryIO:
        try:
            if self._path.is_dir():
                raise InputError(f"{self.name}: is a directory")
            return self._path.open("rb")
        except FileNotFoundError:
            raise InputError(f"{self.name}: no such file") from None
        except PermissionError:
            raise InputError(f"{self.name}: permission denied") from None
        except OSError as exc:
            raise InputError(f"{self.name}: {exc.strerror or exc}") from None

    def head(self, n: int, max_len: int) -> list[str]:
        out: list[str] = []
        with self._open() as fh:
            for raw in iter_lines(fh, max_len):
                if raw.text is not None and raw.text.strip():
                    out.append(raw.text)
                    if len(out) >= n:
                        break
        return out

    def lines(self, max_len: int) -> Iterator[RawLine]:
        with self._open() as fh:
            yield from iter_lines(fh, max_len)


class StdinSource:
    def __init__(self, stream: BinaryIO | None = None) -> None:
        self.name = STDIN_NAME
        self._stream = stream

    def head(self, n: int, max_len: int) -> list[str]:
        return []  # never read ahead on stdin: it could block (DESIGN D-15)

    def lines(self, max_len: int) -> Iterator[RawLine]:
        stream = self._stream if self._stream is not None else sys.stdin.buffer
        yield from iter_lines(stream, max_len)
