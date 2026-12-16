"""The autouse socket guard refuses connections that leave the machine."""

from __future__ import annotations

import socket

import pytest


def test_guard_blocks_non_loopback() -> None:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        with pytest.raises(RuntimeError, match="non-loopback"):
            # The guard raises before connect(), so nothing leaves the machine.
            sock.connect(("203.0.113.10", 80))
    finally:
        sock.close()
