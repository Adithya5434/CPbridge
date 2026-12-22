"""cpbridge — Standalone headless P2P & LAN camera library and CLI.

Completely self-contained pure-Python implementation (stdlib-only core) with
zero proprietary DLLs, zero ``ctypes``, and zero external GUI dependencies.

Authenticate once via ``Camera(...)``, then call any method independently::

    from cpbridge import Camera

    with Camera(sn="YOUR_SERIAL_NUMBER", password="...") as cam:
        print(cam.list_cameras())
        url = cam.start_rtsp(0)
        ok, frame = cam.read(0)
"""

from __future__ import annotations

from .client import Camera, StreamInfo
from .sdk import NetSDKError

__all__ = [
    "Camera",
    "NetSDKError",
    "StreamInfo",
]
