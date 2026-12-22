"""
Simple runnable walkthrough of CPbridge's Camera API (no argparse).

Replace the placeholder serial number and password below, then run:
    python example.py
"""

from __future__ import annotations

from cpbridge import Camera
from cpbridge.client import build_rtsp_url


def main() -> None:
    # 1. Helper: format a direct LAN RTSP URL (1-based channel number)
    lan_url = build_rtsp_url(ip="192.168.x.x", username="admin", password="YOUR_PASSWORD", port=554, channel_1based=1, subtype=0)
    print("Example direct LAN RTSP URL format:", lan_url)

    # 2. Create a single Camera instance (lazy connection by default, use cam.connect() to authenticate manually)
    cam = Camera(sn="YOUR_DEVICE_SN", user="admin", password="YOUR_PASSWORD", aspect="16:9", debug=False)
    print("Connected before connect():", cam.is_connected)

    try:
        # 3. Authenticate once (or use `with Camera(...) as cam:`)
        cam.connect()
        print("Connected after connect():", cam.is_connected)

        # 4. Discover live channels & names directly from the NVR/camera
        cameras = cam.list_cameras()
        print(f"Found {len(cameras)} channel(s):")
        for ch in cameras:
            print(f"  ch={ch['channel']}: {ch['name']}")

        # 5. Start video stream(s)
        cam.start([0], hd=True, wait=True, timeout=15.0)
        print("Stream info:", cam.info(0))

        # 6. Expose the channel(s) over local RTSP
        urls = cam.start_rtsp([0], port=8554, host="127.0.0.1", hd=True, aspect="16:9", wait=True)
        print("Active RTSP URLs:", urls)
        print("All RTSP mounts:", cam.rtsp_urls)
        print("RTSP URL for ch=0:", cam.rtsp_url(0))

        # 7. Grab a decoded BGR NumPy frame (OpenCV-style)
        ok, frame = cam.read(0, stretch=True, timeout=10.0)
        if ok and frame is not None:
            print(f"read() frame shape: {frame.shape}, dtype={frame.dtype}")
        else:
            print("read() timed out waiting for a frame")

        # 8. Grab the latest frame directly with get_frame()
        latest = cam.get_frame(0, stretch=True, timeout=10.0)
        if latest is not None:
            print(f"get_frame() shape: {latest.shape}")

        # 9. Iterate over a few continuous frames (great for OpenCV / AI loops)
        print("Reading 5 frames via iter_frames()...")
        for idx, img in enumerate(cam.iter_frames(0, stretch=True), start=1):
            print(f"  frame #{idx}: shape={img.shape}")
            if idx >= 5:
                break

        # 10. Change aspect ratio live (affects both RTSP and decoded frames)
        cam.set_aspect("16:9", channel=0)

        # 11. Keep the local RTSP server running until you press Ctrl+C
        print("\nStreaming active. Open the RTSP URL in VLC / ffplay / mpv.")
        print("Press Ctrl+C to stop.")
        cam.wait()

    except KeyboardInterrupt:
        print("\nStopping...")
    finally:
        # 12. Clean shutdown (stops RTSP, stops streams, logs out)
        cam.stop_rtsp()
        cam.stop()
        cam.disconnect()
        print("Disconnected:", not cam.is_connected)


if __name__ == "__main__":
    main()
