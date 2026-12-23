# CPbridge Reference (CLI & Python API)

Quick navigation:
- [CLI Reference](#cli-reference)
- [Python `Camera` API](#python-camera-api)
  - [Connection & Discovery](#connection--discovery)
  - [Stream & RTSP Server Control](#stream--rtsp-server-control)
  - [Frame Access](#frame-access)
  - [Settings & Status](#settings--status)
- [Function Parameters](#function-parameters)
  - [`Camera(...)`](#camera)
  - [`cam.start(...)`](#camstart)
  - [`cam.start_rtsp(...)`](#camstart_rtsp)
  - [`build_rtsp_url(...)`](#build_rtsp_url)

---

## CLI Reference

Run via `cpbridge [flags]` or `python -m cpbridge [flags]`.

| Flag | Default | Description |
| :--- | :--- | :--- |
| `--sn` | - | InstaOn P2P device serial number |
| `--ip` | - | LAN IP address (when not using `--sn`) |
| `--port` | `25001` / `37777` / `554` | Remote device port (`P2P` / `SDK` / `RTSP`) |
| `--use-sdk` | `False` | Use DVRIP protocol over LAN instead of direct RTSP |
| `--user` | `admin` | Camera / NVR username |
| `--password` | prompt / `KVMS_PASSWORD` | Password (prompts securely if omitted) |
| `--list` | `False` | List live channels from the device and exit |
| `--channel` | `0` | Single 0-based channel index |
| `--channels` | - | Multiple channels, e.g. `0,1,3` or `0-3` |
| `--sd` | `False` | Use SD substream instead of HD main stream |
| `--aspect` | `16:9` | Target display aspect (`16:9`, `4:3`, `native`) |
| `--rtsp-host` | `127.0.0.1` | Local bind address (`0.0.0.0` for LAN access) |
| `--rtsp-port` | `8554` | Local RTSP server listening port |
| `--rtsp-path` | `/ch0` | Custom mount path for single-channel streams |
| `--rtsp-user` | `admin` | Optional username for local RTSP Basic auth |
| `--rtsp-password` | - | Optional password to enable local RTSP Basic auth |
| `--duration` | unlimited | Auto-stop after `N` seconds |
| `--timeout` | `15.0` | Connection / first-frame timeout in seconds |
| `--json` | `False` | Print structured JSON output |
| `--quiet` | `False` | Suppress status messages |
| `--debug` | `False` | Print verbose P2P, DVRIP, and RTSP debug logs to `stderr` |

---

## Python `Camera` API

Create one `Camera(...)` instance (`sn=...` for P2P, or `ip=...` for LAN) and call any of these methods on it without re-authenticating:

```python
from cpbridge import Camera
from cpbridge.client import build_rtsp_url
```

### Connection & Discovery

| Method / Property | Description |
| :--- | :--- |
| `Camera(...)` | Initialize a camera/NVR controller (lazy connection — connects automatically on first call, or immediately with `.connect()` / `with Camera(...) as cam:`). |
| `cam.connect(force=False)` | Open the P2P tunnel and authenticate immediately (`force=True` to reconnect). |
| `cam.disconnect()` / `cam.close()` | Stop all active streams and RTSP servers, and log out cleanly. |
| `cam.is_connected` | Property returning `True` if currently logged in, `False` before connecting or after `disconnect()`. |
| `cam.list_cameras()` | Query the live channel list (`[{"channel": 0, "name": "..."}, ...]`) directly from the NVR/camera. |

### Stream & RTSP Server Control

| Method / Property | Description |
| :--- | :--- |
| `cam.start(channel=0, ...)` | Start receiving video on one channel (`0`) or multiple channels (`[0, 1]`), returning `StreamInfo` (or `{ch: StreamInfo}`). |
| `cam.stop(channel=None)` | Stop one channel (`cam.stop(0)`) or all channels (`cam.stop()`) without logging out. |
| `cam.wait_ready(channel=0, timeout=15.0)` | Block until at least one video frame arrives on `channel` (returns `True` / `False`). |
| `cam.start_rtsp(channel=0, ...)` | Serve one or multiple channels over local RTSP on one port (`/ch0`, `/ch1`, ...) and return the URL string or `{ch: url}`. |
| `cam.stop_rtsp(channel=None)` | Stop serving RTSP for one channel or all channels (shuts down the RTSP server when no mounts remain). |
| `cam.rtsp_url(channel=0)` | Return the active RTSP URL for `channel`, or `None` if not serving RTSP. |
| `cam.rtsp_urls` | Property returning `{channel: url}` for every channel currently exposed over RTSP. |
| `cam.wait()` | Block until `Ctrl+C` so background RTSP servers stay alive in headless scripts. |

### Frame Access

| Method | Description |
| :--- | :--- |
| `cam.get_frame(channel=0, *, stretch=True, timeout=10.0)` | Return the latest decoded BGR `uint8` NumPy array `(H, W, 3)`, or `None` on timeout. |
| `cam.read(channel=0, *, stretch=True, timeout=10.0)` | OpenCV-style `ok, frame = cam.read(0)` helper returning `(bool, ndarray \| None)`. |
| `cam.iter_frames(channel=0, *, stretch=True, timeout=10.0)` | Generator yielding new BGR NumPy frames continuously for OpenCV/AI loops. |

### Settings & Status

| Function / Method | Description |
| :--- | :--- |
| `cam.set_aspect(aspect="16:9", channel=None)` | Change the target aspect ratio (`"16:9"`, `"4:3"`, `"native"`) live for RTSP and decoded frames. |
| `cam.info(channel=0)` | Return `StreamInfo` (`running`, `codec`, `width`, `height`, `fps`, `frames_received`, `bytes_received`, `rtsp_url`). |
| `build_rtsp_url(...)` | Standalone helper (`from cpbridge.client import build_rtsp_url`) to format a direct Dahua/CP Plus RTSP URL. |

---

## Function Parameters

### `Camera(...)`

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `sn` | `None` | InstaOn P2P serial number. Setting `sn` selects P2P mode. |
| `password` | `""` | Camera / NVR login password. |
| `ip` | `None` | LAN IP address (used when `sn` is not provided). |
| `port` | `None` | Remote device port (`25001` for P2P, `37777` for `use_sdk=True`, `554` for direct RTSP). |
| `user` | `"admin"` | Camera / NVR login username. |
| `use_sdk` | `False` | When using `ip`: `True` uses LAN DVRIP (`37777`), `False` uses direct RTSP (`554`). |
| `aspect` | `"16:9"` | Default display aspect ratio (`"16:9"`, `"4:3"`, `(w, h)`, or `"native"` / `None`). |
| `libs_dir` | `None` | Legacy compatibility parameter (ignored in pure-Python mode). |
| `connect_timeout` | `15.0` | Timeout in seconds for P2P tunnel setup and login. |
| `debug` | `False` | When `True`, prints verbose P2P, DVRIP, stream, and RTSP debug logs to `stderr`. |

### `cam.start(...)`

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `channel` | `0` | Single 0-based channel index (`0`) or sequence of channels (`[0, 1, 2]`). |
| `hd` | `True` | `True` for HD main stream (`subtype=0`); `False` for SD substream (`subtype=1`). |
| `aspect` | `None` | Override `Camera(..., aspect=...)` for this stream (`"16:9"`, `"4:3"`, `"native"`). |
| `fallback_substream` | `True` | If `hd=True` fails (`0x80000055`), automatically retry the SD substream (`subtype=1`). |
| `wait` | `False` | If `True`, blocks until the first video frame arrives (or `timeout` expires). |
| `timeout` | `15.0` | Wait timeout in seconds when `wait=True`. |

### `cam.start_rtsp(...)`

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `channel` | `0` | Single 0-based channel (`0`) or sequence of channels (`[0, 1]`) to publish over RTSP. |
| `port` | `8554` | Local RTSP server TCP port (shared by all channels in the call). |
| `host` | `"127.0.0.1"` | Local bind address (`"127.0.0.1"` for local-only, `"0.0.0.0"` to allow LAN clients). |
| `path` | `None` | Custom RTSP route for a single channel (defaults to `"/ch{channel}"`; ignored for lists). |
| `hd` | `True` | `True` for HD main stream, `False` for SD substream (when auto-starting a channel). |
| `aspect` | `None` | Target display aspect ratio (`"16:9"`, `"4:3"`, `"native"`), overriding `Camera` default. |
| `wait` | `True` | Wait until at least one frame arrives before returning the RTSP URL(s). |
| `timeout` | `15.0` | Wait timeout in seconds when `wait=True`. |
| `rtsp_user` | `None` | Optional username for local RTSP Basic auth (defaults to `"admin"` when `rtsp_password` is set). |
| `rtsp_password` | `None` | Optional password to require HTTP Basic auth on the local RTSP server. |

### `build_rtsp_url(...)`

| Parameter | Default | Description |
| :--- | :--- | :--- |
| `ip` | *(required)* | Camera or NVR LAN IP address. |
| `username` | `"admin"` | Login username (URL-encoded automatically). |
| `password` | `""` | Login password (URL-encoded automatically). |
| `port` | `554` | Native RTSP port on the camera/NVR. |
| `channel_1based` | `1` | **1-based** channel number (`1` = first camera, as required by native Dahua/CP Plus RTSP URLs). |
| `subtype` | `0` | Stream profile (`0` = HD main stream, `1` = SD substream). |
