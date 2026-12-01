# Copyright (c) Microsoft Corporation.
# Licensed under the MIT License.

"""Immutable JSON publication for generation artifacts."""

import json
import os
import tempfile
from pathlib import Path

from .contracts import Contract


def immutable_json(path: Path, value: Contract | dict) -> None:
    data = value.model_dump(mode="json") if isinstance(value, Contract) else json.loads(json.dumps(value, allow_nan=False))
    if path.exists():
        if json.loads(path.read_text()) != data:
            raise ValueError(f"immutable panel artifact changed: {path.name}")
        return
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", prefix=".panel-", dir=path.parent, delete=False) as stream:
            temporary = Path(stream.name)
            json.dump(data, stream, indent=2, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.link(temporary, path)
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)
