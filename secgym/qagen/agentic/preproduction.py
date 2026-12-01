# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Exclusive ownership for a generation run."""

import fcntl
from contextlib import contextmanager
from pathlib import Path


@contextmanager
def locked_run(output: Path, *, wait: bool = False):
    """Wait only for short metadata transactions; whole-run ownership remains fail-fast."""
    with (output / "run.lock").open("a+") as lock:
        try:
            fcntl.flock(lock, fcntl.LOCK_EX if wait else fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError("this preproduction run already has an owning worker") from error
        yield
