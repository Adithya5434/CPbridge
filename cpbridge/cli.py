"""Headless command-line interface for ``cpbridge`` (powered by ``Camera``)."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import signal
import sys
import time
from typing import List, Optional

from .client import Camera


def parse_channels(channel_single: Optional[int], channels_expr: Optional[str]) -> List[int]:
    """Parse ``--channel`` or ``--channels`` (e.g. '0,1,2' or '0-3') into 0-based indices."""
    if channels_expr:
        out: List[int] = []
        for part in channels_expr.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                a_s, b_s = part.split("-", 1)
                a, b = int(a_s), int(b_s)
                step = 1 if b >= a else -1
                out.extend(range(a, b + step, step))
            else:
                out.append(int(part))
        return list(dict.fromkeys(out))
    return [0 if channel_single is None else int(channel_single)]


def _resolve_password(args: argparse.Namespace) -> str:
    if args.password is not None:
        return args.password
    env_pw = os.environ.get("KVMS_PASSWORD")
    if env_pw is not None:
        return env_pw
    return getpass.getpass(f"Password for {args.user}: ")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="cpbridge",
        description="Standalone headless CP Plus / Dahua P2P & LAN RTSP camera CLI",
    )
    p.add_argument("--sn", help="InstaOn P2P serial number")
    p.add_argument("--ip", help="Direct LAN IP address (if not using --sn)")
    p.add_argument("--port", type=int, default=None, help="Remote port (default: 25001 P2P, 554 RTSP, 37777 SDK)")
    p.add_argument("--use-sdk", action="store_true", help="Use NetSDK TCP protocol for --ip instead of direct RTSP")
    p.add_argument("--user", default="admin", help="Username (default: admin)")
    p.add_argument("--password", default=None, help="Password (or set KVMS_PASSWORD env var)")
    p.add_argument("--list", action="store_true", help="Query live cameras from the device server and exit")
    p.add_argument("--channel", type=int, default=None, help="Single 0-based channel (default: 0)")
    p.add_argument("--channels", default=None, help="Multiple channels, e.g. '0,1,2' or '0-3'")
    p.add_argument("--sd", action="store_true", help="Use substream (SD / low bandwidth) instead of HD main stream")
    p.add_argument("--aspect", default="16:9", help="Output aspect ratio ('16:9', '4:3', 'native')")
    p.add_argument("--rtsp-host", default="127.0.0.1", help="Local RTSP bind address (default: 127.0.0.1)")
    p.add_argument("--rtsp-port", type=int, default=8554, help="Local RTSP server port (default: 8554)")
    p.add_argument("--rtsp-path", default=None, help="Custom mount path for single channel (default: /ch0)")
    p.add_argument("--rtsp-user", default=None, help="Optional username for local RTSP Basic auth")
    p.add_argument("--rtsp-password", default=None, help="Optional password to enable local RTSP Basic auth")
    p.add_argument("--duration", type=float, default=0.0, help="Run for N seconds then exit")
    p.add_argument("--timeout", type=float, default=15.0, help="Connect/first-frame timeout in seconds")
    p.add_argument("--json", action="store_true", help="Print JSON output")
    p.add_argument("--quiet", action="store_true", help="Suppress status output")
    p.add_argument("--debug", action="store_true", help="Enable verbose debug logging to stderr")
    return p


def main(argv: Optional[List[str]] = None) -> int:
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] in ("list", "stream"):
        cmd = raw_argv.pop(0)
        if cmd == "list" and "--list" not in raw_argv:
            raw_argv.append("--list")

    parser = build_parser()
    args = parser.parse_args(raw_argv)

    if not args.sn and not args.ip:
        parser.error("Provide --sn (P2P serial number) or --ip (LAN IP)")

    password = _resolve_password(args)

    stop_requested = False

    def _on_sig(_sig, _frame) -> None:
        nonlocal stop_requested
        stop_requested = True

    signal.signal(signal.SIGINT, _on_sig)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, _on_sig)

    try:
        with Camera(
            sn=args.sn,
            ip=args.ip,
            port=args.port,
            user=args.user,
            password=password,
            use_sdk=args.use_sdk,
            aspect=args.aspect,
            connect_timeout=args.timeout,
            debug=args.debug,
        ) as cam:
            if args.list:
                cams = cam.list_cameras()
                if args.json:
                    print(json.dumps(cams, indent=2))
                else:
                    for item in cams:
                        print(f"ch {item['channel']:2d} (RTSP ch={item['channel'] + 1}): {item['name']}")
                return 0

            channels = parse_channels(args.channel, args.channels)
            hd = not args.sd
            if len(channels) == 1:
                ch = channels[0]
                cam.start_rtsp(
                    ch,
                    port=args.rtsp_port,
                    host=args.rtsp_host,
                    path=args.rtsp_path,
                    hd=hd,
                    aspect=args.aspect,
                    wait=True,
                    timeout=args.timeout,
                    rtsp_user=args.rtsp_user,
                    rtsp_password=args.rtsp_password,
                )
            else:
                cam.start_rtsp(
                    channels,
                    port=args.rtsp_port,
                    host=args.rtsp_host,
                    hd=hd,
                    aspect=args.aspect,
                    wait=True,
                    timeout=args.timeout,
                    rtsp_user=args.rtsp_user,
                    rtsp_password=args.rtsp_password,
                )

            summary = [
                {
                    "channel": ch,
                    "rtsp_url": cam.info(ch).rtsp_url,
                    "codec": cam.info(ch).codec,
                    "width": cam.info(ch).width,
                    "height": cam.info(ch).height,
                    "fps": cam.info(ch).fps,
                    "frames": cam.info(ch).frames_received,
                }
                for ch in channels
            ]
            if args.json:
                print(json.dumps(summary, indent=2), flush=True)
            elif not args.quiet:
                for item in summary:
                    print(
                        f"[rtsp] ch={item['channel']} url={item['rtsp_url']} "
                        f"codec={item['codec']} res={item['width']}x{item['height']} fps={item['fps']}",
                        flush=True,
                    )
                print("[cpbridge] Streaming active (press Ctrl+C to stop).", flush=True)

            deadline = (time.monotonic() + args.duration) if args.duration and args.duration > 0 else None
            while not stop_requested:
                if deadline is not None and time.monotonic() >= deadline:
                    break
                time.sleep(0.25)

        return 0
    except KeyboardInterrupt:
        return 0
    except Exception as exc:
        if getattr(args, "debug", False):
            import traceback

            traceback.print_exc()
        print(f"[error] {exc}", file=sys.stderr)
        return 1
