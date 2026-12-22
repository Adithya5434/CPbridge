# CPbridge

![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-blue.svg)
![Pure Python Protocols](https://img.shields.io/badge/protocols-pure%20python%20(no%20DLLs)-brightgreen.svg)
![Protocols](https://img.shields.io/badge/protocols-InstaOn%20P2P%20%7C%20DVRIP%20%7C%20RTSP-orange.svg)
![Codecs](https://img.shields.io/badge/video-H.264%20%7C%20H.265%20(HEVC)-lightgrey.svg)

Standalone, **pure-Python (standard-library core)** library and CLI for discovering, streaming, decoding, and re-streaming CP Plus / Dahua NVRs and IP cameras over **InstaOn P2P**, **LAN DVRIP**, and **direct RTSP**.

> [!NOTE]
> **AI-Assisted Reverse Engineering:** AI tooling was used heavily in this project to decompile and reverse-engineer the CP Plus desktop camera client and rebuild the entire pipeline cleanly in pure Python.

---

## Installation

Requires **Python 3.10 or newer**.

### Method 1: Install Directly from GitHub (Recommended)

No manual cloning needed - `pip` installs the package and registers the `cpbridge` CLI globally:

```bash
pip install "git+https://github.com/Adithya5434/CPbridge.git"
```

### Method 2: Manual Clone & Local Install

```bash
git clone https://github.com/Adithya5434/CPbridge.git
cd CPbridge
pip install .
```

- For development (edits take effect immediately): `pip install -e .`
- Without installing globally: copy the `cpbridge/` folder next to your script, install `pip install av`, and run `python -m cpbridge ...` or `import cpbridge`.

### Verify Installation

```bash
cpbridge --help
# or
python -m cpbridge --help
```

---

## Usage

You can use `cpbridge` in two ways: as a **terminal RTSP bridge** (for media players and NVR software) or directly inside **Python code**.

### Option A: Command Line

**Step 1 - Find your camera channel numbers**

```bash
cpbridge --sn YOUR_DEVICE_SN --password YOUR_PASSWORD --list
```

This prints each channel index (`0`, `1`, `2`, ...) and its name straight from your NVR. Add `--json` if you want machine-readable output.

**Step 2 - Start the local RTSP stream**

```bash
# Stream a single channel (default port 8554 -> rtsp://127.0.0.1:8554/ch0)
cpbridge --sn YOUR_DEVICE_SN --password YOUR_PASSWORD --channel 0

# Stream multiple channels at once on a custom port (e.g. 9554)
cpbridge --sn YOUR_DEVICE_SN --password YOUR_PASSWORD --channels 0,1,3 --rtsp-port 9554

# Stream SD substream with 4:3 aspect ratio and listen on all LAN interfaces
cpbridge --sn YOUR_DEVICE_SN --password YOUR_PASSWORD --channels 0-3 --rtsp-host 0.0.0.0 --rtsp-port 9554 --sd --aspect 4:3

# Connect directly to a LAN NVR (without P2P cloud) on port 8555
cpbridge --ip 192.168.1.123 --use-sdk --password YOUR_PASSWORD --channels 0-3 --rtsp-port 8555
```

**Step 3 - Watch or ingest the stream**

Once running, point any RTSP-capable player or tool at the printed URL:

```bash
ffplay -rtsp_transport tcp rtsp://127.0.0.1:8554/ch0
```

Or open `rtsp://127.0.0.1:8554/ch0` in **VLC** (`Media -> Open Network Stream`), **OBS** etc.

For all CLI flags and defaults, see [API.md — CLI Reference](API.md#cli-reference).

---

### Option B: Python Library (`from cpbridge import Camera`)

#### 1. Serve Multiple Channels over RTSP + Grab Frames

```python
from cpbridge import Camera

with Camera(sn="YOUR_DEVICE_SN", password="YOUR_PASSWORD") as cam:
    # Query live channel names from the NVR/camera
    for ch in cam.list_cameras():
        print(ch["channel"], ch["name"])

    # Serve channels 0 and 1 on port 8554 (16:9 SAR-corrected)
    urls = cam.start_rtsp([0, 1], port=8554, hd=True, aspect="16:9")
    print("RTSP feeds:", urls)
    # -> {0: 'rtsp://127.0.0.1:8554/ch0', 1: 'rtsp://127.0.0.1:8554/ch1'}

    # Read a decoded BGR NumPy frame
    ok, frame = cam.read(channel=0)
    if ok:
        print("Frame shape:", frame.shape)

    cam.wait()  # Keep RTSP server alive until Ctrl+C
```

#### 2. Continuous Frame Loop (OpenCV / AI Inference)

```python
from cpbridge import Camera

with Camera(sn="YOUR_DEVICE_SN", password="YOUR_PASSWORD") as cam:
    cam.start(channel=0, hd=False)  # Start SD substream for fast processing
    for frame in cam.iter_frames(channel=0):
        # frame is a BGR uint8 NumPy array (H, W, 3)
        ...
```

See [example.py](example.py) for a complete runnable script (no CLI flags needed).

---

## API Reference

For the full list of `Camera` methods, properties, parameters, and `build_rtsp_url(...)`, see [API.md](API.md).

---

## Package Structure

```text
├── pyproject.toml        # Package metadata & cpbridge console script entrypoint
├── API.md                # Full Camera API & parameter reference
├── example.py            # Simple runnable walkthrough of all Camera methods (no argparse)
└── cpbridge/
    ├── __init__.py       # Public exports: Camera, NetSDKError, StreamInfo
    ├── __main__.py       # python -m cpbridge entrypoint
    ├── client.py         # Stateful Camera class, stream manager, URL/aspect helpers
    ├── sdk.py            # Pure-Python InstaOn P2P/Relay & DVRIP protocol client
    ├── demuxer.py        # DHAV/CPAV container demuxer & H.264/H.265 NALU splitter
    ├── sps.py            # H.264 & H.265 SPS VUI aspect-ratio (SAR) patcher
    ├── rtsp.py           # Multi-path RTSP/1.0 & RTP (H.264/H.265) server
    └── cli.py            # Argument parser & headless CLI runner
```

---

## Architecture & Protocol Deep Dive

When you connect to a camera by its **serial number (`sn`)**, your computer does not know the NVR's public IP address, and the NVR sits behind NAT/router firewalls. **CPbridge** bridges that gap in 5 sequential stages — turning cloud P2P signaling into standard RTSP video or BGR NumPy frames:

```mermaid
flowchart LR
    subgraph STEP1["1. InstaOn Cloud (UDP :8800/:8900)"]
        direction TB
        S1A["NFGET /probe/p2psrv<br/>(DNS fan-out, WSSE SHA-1)"]
        S1B["/online/p2psrv/{sn}<br/>& /probe/device/{sn}"]
        S1C["/info/device/{sn}<br/>(AES-256-OFB -> :25001)"]
        S1D["/online/relay -> /relay/agent<br/>/relay/start & relay-channel<br/>(DevAuth HMAC-SHA256)"]
        S1A --> S1B --> S1C --> S1D
    end

    subgraph STEP2["2. Tunnel (UDP -> TCP)"]
        direction TB
        S2A["PTCP (24B hdr, SYN/ACK)<br/>SACK, OOO & retransmit"]
        S2B["LHTS (12B hdr + 8B tag)<br/>0x11 Open | 0x10 Data<br/>0x12 Disc | 0x13 Ping<br/>127.0.0.1:&lt;local_port&gt;"]
        S2A --> S2B
    end

    subgraph STEP3["3. DVRIP (TCP)"]
        direction TB
        S3A["0xA0 / 0xAE Auto-TLS<br/>Realm + MD5 Auth"]
        S3B["0xA8 Channel List"]
        S3C["0xF4 Realplay & Keepalive<br/>stream=0 (HD) / 1 (SD)"]
        S3A --> S3B --> S3C
    end

    subgraph STEP4["4. Demux & SAR"]
        direction TB
        S4A["DHAV / CPAV Demuxer<br/>Annex-B H.264 / H.265"]
        S4B["SPS VUI SAR Patcher<br/>2:1 / 16:11 (no re-encode)"]
        S4A --> S4B
    end

    subgraph STEP5["5. Output"]
        direction TB
        OUT1["RTSP/1.0 (:8554/chN)<br/>RFC 6184 / 7798 + RTCP SR"]
        OUT2["PyAV Decoder<br/>BGR NumPy Frames"]
    end

    LAN["LAN DVRIP (:37777)"] --> S3A
    STEP1 --> STEP2 --> STEP3 --> STEP4
    S4B --> OUT1
    S4B --> OUT2
```

### Step 1: InstaOn Cloud Signaling (`NFGET` / `NFPOST` over UDP `:8800` / `:8900`)

To reach an NVR behind NAT without port forwarding, `cpbridge/sdk.py` talks to the InstaOn cloud directory (`instaonserver.com:8800`, fallback `instaonserverctc.com:8800`) using HTTP-like UDP messages (`NFGET` / `NFPOST`). Every request is signed with an `Authorization: WSSE profile="UsernameToken"` / `X-WSSE` header computed from `SHA-1(nonce + created + "DHP2P:" + wsse_user + ":" + app_key)`:

1. **Fast server selection (`NFGET /probe/p2psrv`):** The cloud hostname resolves to multiple A-records. CPbridge probes all resolved IPs in parallel and picks the fastest responder.
2. **Device lookup (`NFGET /online/p2psrv/{sn}` & `NFGET /probe/device/{sn}`):** Finds the device's assigned server and confirms it is currently online.
3. **Encrypted device info (`NFGET /info/device/{sn}`):** Downloads the encrypted `<Info>` XML payload and decrypts it using a pure-Python **AES-256-OFB** implementation to extract the device salt and internal service port (commonly `25001` for DVRIP).
4. **Relay reservation & ticket (`NFGET /online/relay` → `/relay/agent` → `/relay/start/{token}` → `/device/{sn}/relay-channel`):** Allocates a relay agent and sends a signed XML request containing `<DevAuth>` (base64 HMAC-SHA256) so the cloud relay bridges traffic between your PC and the NVR.

### Step 2: Reliable Multiplexed Tunnel (`PTCP` + `LHTS`)

Because the relay carries traffic over **UDP**, `cpbridge/sdk.py` wraps it in two protocol layers (`_PTCPTunnel`):

1. **`PTCP` Reliability Layer (24-byte header, magic `b"PTCP"`):** Performs a TCP-style 3-way handshake (`SYN` flag `0x0002` → `ACK`), tracks sequence/acknowledgment numbers, buffers out-of-order packets, sends selective acknowledgments (`SACK`), and retransmits lost packets. Dedicated reader (`InstaOn-PTCP-Rx`) and dispatcher (`InstaOn-LHTS-Tx`) threads prevent blocking.
2. **`LHTS` Multiplexer (12-byte header + 8-byte connection tag):** Multiplexes multiple logical TCP streams over the single `PTCP` tunnel using frame types:
   - `0x11` — Open virtual channel (target remote port, e.g. `25001`)
   - `0x10` — Stream payload data
   - `0x12` — Remote disconnect / channel refused (`DISC`)
   - `0x13` — Tunnel keepalive ping
   Each channel is exposed locally at `127.0.0.1:<local_port>`, so upper layers treat it as a normal TCP socket.

### Step 3: DVRIP Control & Video Streaming (TCP)

Whether connected through the P2P loopback port (`127.0.0.1:<local_port>`) or directly over LAN (`ip` + `use_sdk=True`, TCP port `37777`), `cpbridge/sdk.py` speaks the Dahua/CP Plus **DVRIP** binary protocol:

1. **Auto-TLS login (`0xA0` / `0xAE`):** Attempts plaintext login (`0xA0`) first; if newer firmware requires encryption, it automatically upgrades to a TLS-wrapped control socket (`0xAE`). Authentication uses challenge-response hashing (`Realm` + random token + MD5), so your plain password is never sent on the wire.
2. **Channel discovery (`0xA8` RPC):** Queries the NVR directly for its live channel list (`[{"channel": 0, "name": "..."}, ...]`) used by `cam.list_cameras()` and `--list`.
3. **Realplay & keepalive (`0xF4` RPC):** Requests a passive stream session for the target channel and profile (`stream=0` for HD main stream, `stream=1` for SD substream), opens a separate data subchannel over the same tunnel/IP, and sends periodic `0xF4` keepalive RPCs. If the relay goes silent (`>15s`), the dead tunnel is closed and `auto_reconnect` re-establishes the session cleanly.

### Step 4: Container Demuxing & Zero-Transcode Aspect Fix

1. **`DHAV` / `CPAV` Demuxer (`cpbridge/demuxer.py`):** Strips the 24-byte header (magic `b"DHAV"` / `b"CPAV"`, frame type `0xFD`/`0xFC`/`0xFE`/`0xFB`, payload length, 16-bit millisecond clock, extended tags `0x80` resolution / `0x81` codec+fps) and 8-byte trailer to emit clean Annex-B **H.264** or **H.265 (HEVC)** NAL units.
2. **SPS VUI SAR Patcher (`cpbridge/sps.py`):** Many CCTV streams are encoded horizontally squeezed. Instead of CPU-heavy transcoding, CPbridge rewrites the `vui_parameters` `Extended_SAR` bits directly inside H.264/H.265 SPS NAL units:

| Encoded Stream | Common Resolution | Patched `Extended_SAR` (16:9) | Displayed As |
| :--- | :---: | :---: | :--- |
| **1080N Main** | `960×1080` | `2:1` | `1920×1080` |
| **D1 Substream** | `704×576` | `16:11` | Clean `16:9` |
| **CIF Substream** | `352×288` | `16:11` | Clean `16:9` |

### Step 5: RTSP Server & Python Frame Output

1. **Multi-Path RTSP/1.0 Server (`cpbridge/rtsp.py`):** Serves every active channel on its own route (`/ch0`, `/ch1`, ...) over a single TCP port (default `8554`). Implements `OPTIONS`, `DESCRIBE` (SDP with `sprop-vps`/`sprop-sps`/`sprop-pps`), `SETUP` (`RTP/AVP/TCP` interleaved and `RTP/AVP` UDP), `PLAY`, `GET_PARAMETER`, and `TEARDOWN`, with:
   - **H.264 RTP packetization (RFC 6184):** Single NAL & FU-A (`type 28`)
   - **H.265 RTP packetization (RFC 7798):** Single NAL & FU (`type 49`)
   - **RTCP Sender Reports (RFC 3550, `PT=200`):** Sent before the first IDR and periodically for client sync/liveness
   - **TCP send stability:** `SO_SNDBUF = 2 MB` and `15s` client socket timeout to prevent spurious `-10054` disconnects
   - **Monotonic RTP timestamp sanitizer:** Guards against `DHAV` 16-bit `ms_part` jumps and smooths timestamp resets across auto-reconnects (clamping fallback steps to `<=100ms` so players stay live)
2. **Decoded Python Frames (`PyAV`):** Calling `cam.get_frame()`, `cam.read()`, or `cam.iter_frames()` decodes the stream on demand into BGR `uint8` NumPy arrays `(H, W, 3)` for OpenCV and AI pipelines.

---

## Troubleshooting
- **Error `0x80000055` (`ChannelNotAdd` / Substream Fallback):** If a channel has no HD main stream available, `Camera.start(..., fallback_substream=True)` automatically retries the SD substream (`subtype=1`). If both fail, the NVR has no camera bound to that channel slot.
- **Error `0x80000066` (Login Failed):** Double-check `--user` (usually `admin`), `--password`, and ensure the NVR is reachable over LAN or online on InstaOn P2P.

---

## Limitations

- **View & list only:** You can only list cameras and view live streams (via RTSP or Python frames). Viewing or changing camera/NVR settings (resolution, FPS, motion detection, PTZ, recordings, etc.) is not supported.
- **Video only:** Audio streams are not currently forwarded or decoded.
- **P2P relay stability:** Stream smoothness over InstaOn P2P depends on your internet connection and the cloud relay server; brief network stalls are handled automatically by auto-reconnect.
- **Device compatibility:** Built and tested for CP Plus / Dahua NVRs and IP cameras using InstaOn P2P or DVRIP. Other brands or protocols are not supported.
- **Built with AI:** As this project was built completely with AI, it may contain bugs or unexpected edge cases.

---

## License

This project is licensed under the [MIT License](LICENSE).
