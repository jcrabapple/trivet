"""Shared lifecycle helper for remotely fetched, mtime-cached local datasets."""
from __future__ import annotations

import os
import tempfile
import time
import urllib.request
from contextlib import suppress
from typing import Callable, Generic, Sized, TypeVar

MAX_DATASET_BYTES = 16 * 1024 * 1024
T = TypeVar("T", bound=Sized)


def _str(value: str | Callable[[], str]) -> str:
    return value() if callable(value) else value


class RemoteDataset(Generic[T]):
    """Atomic download, staleness check, and mtime-cached loader."""

    def __init__(self, url: str | Callable[[], str], path: str | Callable[[], str],
                 max_age_days: int, parser: Callable[[str], T], empty: T,
                 max_bytes: int = MAX_DATASET_BYTES) -> None:
        self.url, self.path, self.max_age_days = url, path, max_age_days
        self.parser, self.empty, self.max_bytes = parser, empty, max_bytes
        self._mtime, self._cached_path, self._data = 0.0, "", empty

    def invalidate(self) -> None:
        self._mtime, self._cached_path, self._data = 0.0, "", self.empty

    def refresh(self, timeout: int = 30) -> int:
        path = _str(self.path)
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        tmp_path = ""
        try:
            with urllib.request.urlopen(_str(self.url), timeout=timeout) as resp:
                data = resp.read(self.max_bytes + 1)
            if len(data) > self.max_bytes:
                return 0
            prefix = f".{os.path.basename(path)}."
            with tempfile.NamedTemporaryFile(dir=parent, delete=False, prefix=prefix, suffix=".tmp") as fh:
                tmp_path = fh.name
                fh.write(data)
            os.replace(tmp_path, path)
        except Exception:  # noqa: BLE001 - a stale dataset beats no dataset
            if tmp_path:
                with suppress(OSError):
                    os.unlink(tmp_path)
            return 0
        self.invalidate()
        return len(self.load())

    def load(self) -> T:
        path = _str(self.path)
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return self.empty
        if self._cached_path == path and self._mtime == mtime and self._data:
            return self._data
        try:
            data = self.parser(path)
        except (OSError, ValueError):
            return self.empty
        self._mtime, self._cached_path, self._data = mtime, path, data
        return data

    def ensure(self, max_age_days: int | None = None) -> None:
        limit = self.max_age_days if max_age_days is None else max_age_days
        try:
            age_days = (time.time() - os.path.getmtime(_str(self.path))) / 86400
        except OSError:
            age_days = 1e9
        if age_days > limit:
            self.refresh()

    def size(self) -> int:
        return len(self.load())
