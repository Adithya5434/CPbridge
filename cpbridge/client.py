"""Unified, stateful ``Camera`` interface for CP Plus / Dahua P2P & LAN cameras.

Authenticate once via ``cam = Camera(sn=..., password=...)``, then call any
function independently on that same instance without re-authenticating:

- ``cam.connect()`` / ``cam.disconnect()`` (or ``with Camera(...) as cam:``)
- ``cam.list_cameras()`` — live channel list queried directly from the NVR
- ``cam.start(...)`` / ``cam.stop(...)``
- ``cam.start_rtsp(...)`` / ``cam.stop_rtsp(...)``
- ``cam.get_frame(...)`` / ``cam.read(...)`` / ``cam.iter_frames(...)``
- ``cam.set_aspect(...)`` / ``cam.info(...)``
"""

from __future__ import annotations

import queue
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Tuple, Union
from urllib.parse import quote

from .demuxer import DHAVDemuxer, DemuxedFrame, detect_codec_from_nalus, split_annexb_nalus
from .rtsp import RTSPServer, RTSPStreamFeed
from .sdk import InstaOnTunnel, NetSDKClient, NetSDKError, _dlog


AspectSpec = Union[str, Tuple[int, int], None]


def build_rtsp_url(
    ip: str,
    username: str = "admin",
    password: str = "",
    port: int = 554,
    channel_1based: int = 1,
    subtype: int = 0,
) -> str:
    """Build the direct CP Plus / Dahua RTSP URL."""
    u = quote(username, safe="")
    p = quote(password, safe="")
    return f"rtsp://{u}:{p}@{ip}:{port}/cam/realmonitor?channel={channel_1based}&subtype={subtype}"


def parse_aspect(aspect: AspectSpec = "16:9") -> Optional[Tuple[int, int]]:
    """Convert aspect spec ('16:9', '4:3', 'native', (w, h), or None) to a DAR tuple."""
    if aspect is None:
        return None
    if isinstance(aspect, tuple) and len(aspect) == 2:
        return (int(aspect[0]), int(aspect[1]))
    s = str(aspect).strip().lower()
    if s in ("", "native", "none", "1:1"):
        return None
    if s == "16:9":
        return (16, 9)
    if s == "4:3":
        return (4, 3)
    if ":" in s:
        a, b = s.split(":", 1)
        return (int(a), int(b))
    raise ValueError(f"Unsupported aspect specification: {aspect!r}")


@dataclass
class StreamInfo:
    channel: int
    running: bool
    rtsp_url: Optional[str] = None
    requested_subtype: int = 0
    actual_subtype: int = 0
    codec: Optional[str] = None
    width: Optional[int] = None
    height: Optional[int] = None
    fps: Optional[int] = None
    frames_received: int = 0
    bytes_received: int = 0


class _ChannelState:
    """Internal per-channel stream, optional RTSP feed, and lazy frame decoder."""

    def __init__(
        self,
        cam: "Camera",
        channel: int,
        subtype: int,
        aspect: AspectSpec,
        fallback_substream: bool,
    ) -> None:
        self._cam = cam
        self.channel = channel
        self.subtype = subtype
        self._dar = parse_aspect(aspect)
        self._fallback_substream = fallback_substream

        self.info = StreamInfo(
            channel=channel,
            running=False,
            requested_subtype=subtype,
            actual_subtype=subtype,
        )
        self._sdk: Optional[NetSDKClient] = None
        self._real_handle: int = 0
        self._demuxer = DHAVDemuxer()
        self._first_frame_evt = threading.Event()
        self._stopped = threading.Event()

        # Optional live RTSP feed attached by start_rtsp()
        self._rtsp_lock = threading.Lock()
        self._rtsp_feed: Optional[RTSPStreamFeed] = None
        self._rtsp_server_ref: Optional[RTSPServer] = None
        self._cached_params: List[bytes] = []

        # Lazy frame decoder (only started if get_frame/read/iter_frames is called)
        self._decode_lock = threading.Lock()
        self._decode_started = False
        self._decode_q: "queue.Queue[Optional[Tuple[bytes, Optional[str], bool]]]" = queue.Queue(maxsize=24)
        self._decode_thread: Optional[threading.Thread] = None
        self._latest_frame_lock = threading.Lock()
        self._latest_bgr: Any = None
        self._frame_seq: int = 0
        self._frame_cond = threading.Condition(self._latest_frame_lock)

        # Direct RTSP mode state
        self._direct_url: Optional[str] = None
        self._direct_thread: Optional[threading.Thread] = None

    def start(self) -> None:
        if self.info.running:
            return
        self._stopped.clear()

        if self._cam._mode == "rtsp":
            url = build_rtsp_url(
                ip=self._cam.ip or "",
                username=self._cam.user,
                password=self._cam.password,
                port=self._cam.port,
                channel_1based=self.channel + 1,
                subtype=self.subtype,
            )
            self._direct_url = url
            self.info.rtsp_url = url
            self.info.running = True
            self._first_frame_evt.set()
            return

        last_stat_ts = [time.monotonic()]

        def on_chunk(chunk: bytes) -> None:
            if self._stopped.is_set():
                return
            self.info.bytes_received += len(chunk)
            now = time.monotonic()
            if self._cam.debug and now - last_stat_ts[0] >= 15.0:
                last_stat_ts[0] = now
                with self._rtsp_lock:
                    feed_ref = self._rtsp_feed
                n_clients = len(feed_ref._server._playing_clients_for(feed_ref)) if feed_ref is not None else 0
                _dlog(
                    True,
                    "stream",
                    f"ch={self.channel} alive: frames={self.info.frames_received} bytes={self.info.bytes_received / 1024:.0f}KB res={self.info.width}x{self.info.height} fps={self.info.fps} rtsp_clients={n_clients}",
                )
            for fr in self._demuxer.feed(chunk):
                if fr.media_type != "video":
                    continue
                self.info.frames_received += 1
                if fr.codec:
                    self.info.codec = fr.codec
                if fr.width:
                    self.info.width = fr.width
                if fr.height:
                    self.info.height = fr.height
                if fr.fps:
                    self.info.fps = fr.fps

                if fr.is_keyframe:
                    # Keep recent VPS/SPS/PPS access unit in case RTSP is attached mid-stream
                    self._cached_params = [fr.payload]

                with self._rtsp_lock:
                    feed = self._rtsp_feed
                if feed is not None:
                    feed.push_access_unit(fr.payload, codec_hint=fr.codec, pts_ms=fr.timestamp_ms)

                if self._decode_started:
                    if self._decode_q.full():
                        if fr.is_keyframe:
                            while not self._decode_q.empty():
                                try:
                                    self._decode_q.get_nowait()
                                except queue.Empty:
                                    break
                        else:
                            try:
                                self._decode_q.get_nowait()
                            except queue.Empty:
                                pass
                    self._decode_q.put((fr.payload, fr.codec, fr.is_keyframe))

                if not self._first_frame_evt.is_set():
                    self._first_frame_evt.set()
                    _dlog(
                        self._cam.debug,
                        "stream",
                        f"ch={self.channel} first frame: codec={self.info.codec} res={self.info.width}x{self.info.height} fps={self.info.fps}",
                    )

        def on_stream_closed() -> None:
            if self._stopped.is_set():
                return
            _dlog(self._cam.debug, "stream", f"ch={self.channel} stream stopped unexpectedly")
            self.info.running = False
            self._real_handle = 0
            with self._frame_cond:
                self._frame_cond.notify_all()
            if self._cam.auto_reconnect and not getattr(self, "_reconnecting", False):
                self._reconnecting = True
                threading.Thread(
                    target=_reconnect_loop,
                    name=f"kvms-reconnect-ch{self.channel}",
                    daemon=True,
                ).start()

        def _open_stream() -> None:
            sdk, rh, actual_sub = self._cam._open_realplay(
                channel=self.channel,
                stream_type=self.subtype,
                on_data=on_chunk,
                fallback_substream=self._fallback_substream,
                on_close=on_stream_closed,
            )
            self._sdk = sdk
            self._real_handle = rh
            self.info.actual_subtype = actual_sub
            self.info.running = True

        def _reconnect_loop() -> None:
            delays = (1.5, 3.0, 5.0, 10.0)
            attempt = 0
            try:
                while not self._stopped.is_set():
                    delay = delays[min(attempt, len(delays) - 1)]
                    attempt += 1
                    _dlog(
                        self._cam.debug,
                        "stream",
                        f"ch={self.channel} auto-reconnecting in {delay:.1f}s (attempt={attempt})...",
                    )
                    if self._stopped.wait(delay):
                        return
                    try:
                        self._demuxer = DHAVDemuxer()
                        _open_stream()
                        with self._rtsp_lock:
                            if self._rtsp_feed is not None:
                                self._rtsp_feed.reset_clients_for_keyframe()
                        _dlog(self._cam.debug, "stream", f"ch={self.channel} auto-reconnect succeeded")
                        return
                    except Exception as exc:
                        _dlog(self._cam.debug, "stream", f"ch={self.channel} auto-reconnect failed: {exc}")
            finally:
                self._reconnecting = False

        _open_stream()

    def attach_rtsp(self, server: RTSPServer, feed: RTSPStreamFeed) -> str:
        feed.set_target_dar(self._dar)
        with self._rtsp_lock:
            self._rtsp_server_ref = server
            self._rtsp_feed = feed
            for au in self._cached_params:
                feed.push_access_unit(au, codec_hint=self.info.codec)
        self.info.rtsp_url = feed.url
        return feed.url

    def detach_rtsp(self) -> None:
        with self._rtsp_lock:
            srv = self._rtsp_server_ref
            feed = self._rtsp_feed
            self._rtsp_feed = None
            self._rtsp_server_ref = None
        if srv is not None and feed is not None:
            srv.remove_stream(feed.path)
        self.info.rtsp_url = self._direct_url

    def set_aspect(self, aspect: AspectSpec) -> None:
        self._dar = parse_aspect(aspect)
        with self._rtsp_lock:
            if self._rtsp_feed is not None:
                self._rtsp_feed.set_target_dar(self._dar)

    def wait_ready(self, timeout: float = 15.0) -> bool:
        return self._first_frame_evt.wait(timeout=timeout)

    def _ensure_decoder(self, stretch: bool) -> None:
        with self._decode_lock:
            if self._decode_started:
                return
            self._decode_started = True
            if self._cam._mode == "rtsp":
                t = threading.Thread(
                    target=self._direct_decode_loop,
                    args=(stretch,),
                    daemon=True,
                    name=f"RTSPDecode-ch{self.channel}",
                )
                self._direct_thread = t
                t.start()
            else:
                t = threading.Thread(
                    target=self._decode_loop,
                    args=(stretch,),
                    daemon=True,
                    name=f"SDKDecode-ch{self.channel}",
                )
                self._decode_thread = t
                t.start()

    def _convert_frame(self, av_frame: Any, stretch: bool) -> Any:
        w, h = av_frame.width, av_frame.height
        self.info.width = w
        self.info.height = h
        if stretch and self._dar is not None:
            dar_ratio = self._dar[0] / max(1, self._dar[1])
            cur_ratio = w / max(1, h)
            if abs(cur_ratio - dar_ratio) > 0.05:
                target_w = max(2, int(round(h * dar_ratio)) & ~1)
                return av_frame.reformat(width=target_w, height=h, format="bgr24").to_ndarray()
        return av_frame.reformat(format="bgr24").to_ndarray()

    def _publish_bgr(self, arr: Any) -> None:
        with self._frame_cond:
            self._latest_bgr = arr
            self._frame_seq += 1
            self._frame_cond.notify_all()

    def _decode_loop(self, stretch: bool) -> None:
        import av

        ffmpeg_err = getattr(av, "FFmpegError", Exception)
        codec_ctx = None
        active_codec = None

        # Pre-seed parameter sets if decoding starts mid-stream
        for au in self._cached_params:
            try:
                self._decode_q.put_nowait((au, self.info.codec, True))
            except queue.Full:
                pass

        while not self._stopped.is_set():
            try:
                item = self._decode_q.get(timeout=0.4)
            except queue.Empty:
                continue
            if item is None:
                break
            payload, codec_hint, _ = item
            if not codec_hint:
                codec_hint = detect_codec_from_nalus(split_annexb_nalus(payload))
            if not codec_hint:
                continue
            if codec_ctx is None or active_codec != codec_hint:
                active_codec = codec_hint
                self.info.codec = codec_hint
                codec_ctx = av.CodecContext.create(codec_hint, "r")
                codec_ctx.thread_type = "SLICE"
                codec_ctx.thread_count = 1
            try:
                for pkt in codec_ctx.parse(payload):
                    for frame in codec_ctx.decode(pkt):
                        if self._stopped.is_set():
                            return
                        self._publish_bgr(self._convert_frame(frame, stretch))
            except ffmpeg_err:
                continue

    def _direct_decode_loop(self, stretch: bool) -> None:
        import av

        assert self._direct_url is not None
        opts = {
            "rtsp_transport": "tcp",
            "fflags": "nobuffer",
            "flags": "low_delay",
            "stimeout": "10000000",
        }
        container = av.open(self._direct_url, options=opts, timeout=10.0)
        try:
            stream = container.streams.video[0]
            stream.thread_type = "SLICE"
            stream.thread_count = 1
            self.info.codec = stream.codec_context.name
            for pkt in container.demux(stream):
                if self._stopped.is_set():
                    break
                for frame in pkt.decode():
                    if self._stopped.is_set():
                        break
                    self.info.frames_received += 1
                    self._publish_bgr(self._convert_frame(frame, stretch))
        finally:
            container.close()

    def get_frame(self, stretch: bool = True, timeout: float = 10.0, after_seq: int = -1) -> Tuple[Optional[Any], int]:
        if not self.info.running:
            self.start()
        self._ensure_decoder(stretch=stretch)
        deadline = time.monotonic() + timeout
        with self._frame_cond:
            while not self._stopped.is_set():
                if self._latest_bgr is not None and self._frame_seq > after_seq:
                    return self._latest_bgr.copy(), self._frame_seq
                rem = deadline - time.monotonic()
                if rem <= 0:
                    return None, self._frame_seq
                self._frame_cond.wait(timeout=min(0.25, rem))
        return None, self._frame_seq

    def stop(self) -> None:
        if self._stopped.is_set() and not self.info.running:
            return
        self._stopped.set()
        self.info.running = False
        self.detach_rtsp()
        if self._sdk is not None and self._real_handle:
            try:
                self._sdk.stop_realplay(self._real_handle)
            except Exception:
                pass
            self._real_handle = 0
        try:
            self._decode_q.put_nowait(None)
        except queue.Full:
            pass
        with self._frame_cond:
            self._frame_cond.notify_all()


class Camera:
    """Stateful standalone CP Plus / Dahua camera or NVR controller.

    Create one instance, authenticate once, and call any method independently:
    ``list_cameras()``, ``start()``, ``stop()``, ``start_rtsp()``, ``stop_rtsp()``,
    ``get_frame()``, ``read()``, ``iter_frames()``, ``info()``.
    """

    def __init__(
        self,
        sn: Optional[str] = None,
        password: str = "",
        *,
        ip: Optional[str] = None,
        port: Optional[int] = None,
        user: str = "admin",
        use_sdk: bool = False,
        aspect: AspectSpec = "16:9",
        libs_dir: Optional[Union[str, Path]] = None,
        connect_timeout: float = 15.0,
        auto_reconnect: bool = True,
        debug: bool = False,
    ) -> None:
        if sn:
            self._mode = "p2p"
        elif ip:
            self._mode = "netsdk" if use_sdk else "rtsp"
        else:
            raise ValueError("Provide either sn (P2P serial number) or ip (LAN address)")

        self.sn = sn
        self.ip = ip
        self.port = int(port) if port is not None else {"p2p": 25001, "netsdk": 37777, "rtsp": 554}[self._mode]
        self.user = user
        self.password = password
        self._default_aspect = aspect
        self._libs_dir = Path(libs_dir) if libs_dir is not None else None
        self._connect_timeout = float(connect_timeout)
        self.auto_reconnect = bool(auto_reconnect)
        self.debug = bool(debug)

        self._conn_lock = threading.Lock()
        self._tunnel: Optional[InstaOnTunnel] = None
        self._sdk: Optional[NetSDKClient] = None
        self._channels: Dict[int, _ChannelState] = {}
        self._rtsp_servers: Dict[Tuple[str, int], RTSPServer] = {}

    @property
    def is_connected(self) -> bool:
        if self._mode == "rtsp":
            return True
        if self._mode == "p2p" and (self._tunnel is None or not self._tunnel.is_alive):
            return False
        return self._sdk is not None and self._sdk.is_connected

    # --- Authentication / Connection ---

    def connect(self, *, force: bool = False) -> "Camera":
        """Authenticate once (opens InstaOn P2P tunnel + NetSDK session if needed)."""
        if self._mode == "rtsp":
            return self
        self._ensure_sdk(force_reconnect=force)
        return self

    def _ensure_sdk(self, force_reconnect: bool = False) -> NetSDKClient:
        with self._conn_lock:
            tunnel_ok = self._mode != "p2p" or (self._tunnel is not None and self._tunnel.is_alive)
            if not force_reconnect and tunnel_ok and self._sdk is not None and self._sdk.is_connected:
                return self._sdk
            if self._sdk is not None:
                try:
                    self._sdk.close()
                except Exception:
                    pass
                self._sdk = None
            if self._tunnel is not None:
                try:
                    self._tunnel.close()
                except Exception:
                    pass
                self._tunnel = None

            is_p2p = self._mode == "p2p"
            _dlog(self.debug, "camera", f"Authenticating mode={self._mode} target={self.sn or self.ip}:{self.port}")
            if is_p2p:
                tunnel = InstaOnTunnel(self._libs_dir, debug=self.debug)
                try:
                    lp = tunnel.connect(
                        serial_number=self.sn or "",
                        username=self.user,
                        password=self.password,
                        remote_port=self.port,
                        timeout_sec=self._connect_timeout,
                    )
                except Exception:
                    tunnel.close()
                    raise
                self._tunnel = tunnel
                login_ip, login_port = "127.0.0.1", lp
            else:
                login_ip, login_port = self.ip or "", self.port

            sdk = NetSDKClient(self._libs_dir, debug=self.debug)
            try:
                sdk.login(login_ip, login_port, self.user, self.password, p2p_tunnel=is_p2p)
            except Exception:
                sdk.close()
                if self._tunnel is not None:
                    self._tunnel.close()
                    self._tunnel = None
                raise
            self._sdk = sdk
            return sdk

    def _reconnect_if_stale(self, failed_sdk: NetSDKClient) -> NetSDKClient:
        with self._conn_lock:
            tunnel_ok = self._mode != "p2p" or (self._tunnel is not None and self._tunnel.is_alive)
            if tunnel_ok and self._sdk is not None and self._sdk is not failed_sdk and self._sdk.is_connected:
                return self._sdk
        return self._ensure_sdk(force_reconnect=True)

    def _open_realplay(
        self,
        channel: int,
        stream_type: int,
        on_data: Callable[[bytes], None],
        fallback_substream: bool = True,
        on_close: Optional[Callable[[], None]] = None,
    ) -> Tuple[NetSDKClient, int, int]:
        sdk = self._ensure_sdk()
        try:
            rh = sdk.start_realplay(channel, stream_type, on_data, on_close=on_close)
            return sdk, rh, stream_type
        except NetSDKError as exc:
            tunnel_ok = self._mode != "p2p" or (self._tunnel is not None and self._tunnel.is_alive)
            # Only nuke the shared P2P tunnel if the tunnel/session itself actually died
            if not sdk.is_connected or not tunnel_ok:
                sdk = self._reconnect_if_stale(sdk)
                try:
                    rh = sdk.start_realplay(channel, stream_type, on_data, on_close=on_close)
                    return sdk, rh, stream_type
                except NetSDKError as exc2:
                    if fallback_substream and stream_type == 0 and exc2.code in (0x80000055, 0x8000040A):
                        _dlog(self.debug, "camera", f"ch={channel} HD failed (0x{exc2.code:08x}); retrying SD substream")
                        rh = sdk.start_realplay(channel, 1, on_data, on_close=on_close)
                        return sdk, rh, 1
                    raise
            if fallback_substream and stream_type == 0 and exc.code in (0x80000055, 0x8000040A):
                if not sdk.is_connected or (self._mode == "p2p" and (self._tunnel is None or not self._tunnel.is_alive)):
                    sdk = self._reconnect_if_stale(sdk)
                _dlog(self.debug, "camera", f"ch={channel} HD failed (0x{exc.code:08x}); retrying SD substream")
                rh = sdk.start_realplay(channel, 1, on_data, on_close=on_close)
                return sdk, rh, 1
            raise

    def disconnect(self) -> None:
        """Stop all streams/RTSP servers and log out."""
        self.stop()
        for srv in list(self._rtsp_servers.values()):
            srv.stop()
        self._rtsp_servers.clear()
        with self._conn_lock:
            if self._sdk is not None:
                try:
                    self._sdk.close()
                except Exception:
                    pass
                self._sdk = None
            if self._tunnel is not None:
                try:
                    self._tunnel.close()
                except Exception:
                    pass
                self._tunnel = None

    close = disconnect

    # --- Live Camera Discovery on NVR ---

    def list_cameras(self) -> List[Dict[str, Any]]:
        """Query all live cameras/channels directly from the connected device server."""
        if self._mode == "rtsp":
            return [{"channel": 0, "name": "Camera 1"}]
        sdk = self._ensure_sdk()
        return sdk.query_channels()

    # --- Stream Start / Stop ---

    def start(
        self,
        channel: Union[int, Sequence[int]] = 0,
        *,
        hd: bool = True,
        aspect: Optional[AspectSpec] = None,
        fallback_substream: bool = True,
        wait: bool = False,
        timeout: float = 15.0,
    ) -> Union[StreamInfo, Dict[int, StreamInfo]]:
        """Start receiving stream(s) on one channel or a list of channels."""
        if isinstance(channel, (list, tuple, set)):
            res = {}
            for ch in channel:
                res[int(ch)] = self.start(
                    int(ch),
                    hd=hd,
                    aspect=aspect,
                    fallback_substream=fallback_substream,
                    wait=wait,
                    timeout=timeout,
                )
            return res

        ch = int(channel)
        subtype = 0 if hd else 1
        use_aspect = self._default_aspect if aspect is None else aspect
        st = self._channels.get(ch)
        if st is not None and st.info.running and st.subtype == subtype:
            if aspect is not None:
                st.set_aspect(use_aspect)
            return st.info
        if st is not None:
            st.stop()

        st = _ChannelState(self, ch, subtype, use_aspect, fallback_substream)
        self._channels[ch] = st
        st.start()
        if wait:
            st.wait_ready(timeout=timeout)
        return st.info

    def stop(self, channel: Optional[int] = None) -> None:
        """Stop one channel or all channels without logging out of the device."""
        if channel is not None:
            st = self._channels.pop(int(channel), None)
            if st is not None:
                st.stop()
            return
        for ch in list(self._channels.keys()):
            st = self._channels.pop(ch, None)
            if st is not None:
                st.stop()

    def wait_ready(self, channel: int = 0, timeout: float = 15.0) -> bool:
        """Wait until at least one video frame arrives on ``channel``."""
        st = self._channels.get(int(channel))
        if st is None:
            return False
        return st.wait_ready(timeout=timeout)

    # --- Separate RTSP Controls ---

    def _get_or_start_rtsp_server(
        self,
        host: str,
        port: int,
        default_path: str,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> RTSPServer:
        req_user = (username if username is not None else "admin") if password else None
        req_pass = password if password else None
        with self._conn_lock:
            for (h, p), srv in self._rtsp_servers.items():
                if h == host and p == port and srv.is_running:
                    srv_user = (srv.username if srv.username is not None else "admin") if srv.password else None
                    srv_pass = srv.password if srv.password else None
                    if (srv_user, srv_pass) != (req_user, req_pass):
                        raise ValueError(
                            f"RTSP server on {host}:{port} is already running with different "
                            "authentication settings. Use matching rtsp_user/rtsp_password "
                            "or choose a different port."
                        )
                    return srv
            srv = RTSPServer(
                host=host,
                port=port,
                path=default_path,
                target_dar=parse_aspect(self._default_aspect),
                debug=self.debug,
                username=req_user,
                password=req_pass,
            )
            srv.start(auto_port=True)
            self._rtsp_servers[(host, srv.port)] = srv
            return srv

    def start_rtsp(
        self,
        channel: Union[int, Sequence[int]] = 0,
        *,
        port: int = 8554,
        host: str = "127.0.0.1",
        path: Optional[str] = None,
        hd: bool = True,
        aspect: Optional[AspectSpec] = None,
        wait: bool = True,
        timeout: float = 15.0,
        rtsp_user: Optional[str] = None,
        rtsp_password: Optional[str] = None,
    ) -> Union[str, Dict[int, str]]:
        """Expose one or multiple channels over RTSP on a shared port (returns URL or {ch: url})."""
        channels = [int(c) for c in channel] if isinstance(channel, (list, tuple, set)) else [int(channel)]
        is_multi = isinstance(channel, (list, tuple, set))

        urls: Dict[int, str] = {}
        srv: Optional[RTSPServer] = None
        for ch in channels:
            st = self._channels.get(ch)
            if st is None or not st.info.running:
                self.start(ch, hd=hd, aspect=aspect)
                st = self._channels[ch]
            elif aspect is not None:
                st.set_aspect(aspect)

            if self._mode == "rtsp":
                urls[ch] = st.info.rtsp_url or ""
                continue

            mount = path if (path and not is_multi) else f"/ch{ch}"
            if srv is None:
                srv = self._get_or_start_rtsp_server(host, port, mount, username=rtsp_user, password=rtsp_password)
            feed = srv.add_stream(mount, target_dar=st._dar)
            urls[ch] = st.attach_rtsp(srv, feed)
            _dlog(self.debug, "rtsp", f"Mounted ch={ch} -> {urls[ch]}")

        if wait:
            for ch in channels:
                self.wait_ready(ch, timeout=timeout)

        return urls if is_multi else urls[channels[0]]

    def stop_rtsp(self, channel: Optional[int] = None) -> None:
        """Stop serving RTSP for one channel or all channels."""
        if channel is not None:
            st = self._channels.get(int(channel))
            if st is not None:
                st.detach_rtsp()
        else:
            for st in self._channels.values():
                st.detach_rtsp()

        # Shut down any RTSP server with no active mounts remaining
        for key, srv in list(self._rtsp_servers.items()):
            with srv._feeds_lock:
                empty = len(srv._feeds) == 0
            if empty or channel is None:
                srv.stop()
                self._rtsp_servers.pop(key, None)

    def rtsp_url(self, channel: int = 0) -> Optional[str]:
        st = self._channels.get(int(channel))
        return st.info.rtsp_url if st is not None else None

    @property
    def rtsp_urls(self) -> Dict[int, str]:
        return {ch: st.info.rtsp_url for ch, st in self._channels.items() if st.info.rtsp_url}

    # --- Frame Access (Python / OpenCV / AI) ---

    def get_frame(self, channel: int = 0, *, stretch: bool = True, timeout: float = 10.0) -> Any:
        """Return the latest decoded BGR numpy array ``(H, W, 3)`` or ``None`` on timeout."""
        ch = int(channel)
        if ch not in self._channels or not self._channels[ch].info.running:
            self.start(ch)
        frame, _ = self._channels[ch].get_frame(stretch=stretch, timeout=timeout)
        return frame

    def read(self, channel: int = 0, *, stretch: bool = True, timeout: float = 10.0) -> Tuple[bool, Any]:
        """OpenCV-style ``ok, frame = cam.read(channel)`` helper."""
        frame = self.get_frame(channel, stretch=stretch, timeout=timeout)
        return (frame is not None), frame

    def iter_frames(
        self,
        channel: int = 0,
        *,
        stretch: bool = True,
        timeout: float = 10.0,
    ) -> Iterator[Any]:
        """Continuously yield decoded BGR numpy frames ``(H, W, 3)`` for ``channel``."""
        ch = int(channel)
        if ch not in self._channels or not self._channels[ch].info.running:
            self.start(ch)
        st = self._channels[ch]
        seq = -1
        while st.info.running:
            frame, seq = st.get_frame(stretch=stretch, timeout=timeout, after_seq=seq)
            if frame is None:
                continue
            yield frame

    # --- Settings & Status ---

    def set_aspect(self, aspect: AspectSpec = "16:9", channel: Optional[int] = None) -> None:
        """Update target aspect ratio ('16:9', '4:3', 'native') for RTSP & decoded frames."""
        if channel is None:
            self._default_aspect = aspect
            for st in self._channels.values():
                st.set_aspect(aspect)
        else:
            st = self._channels.get(int(channel))
            if st is not None:
                st.set_aspect(aspect)

    def info(self, channel: int = 0) -> Optional[StreamInfo]:
        st = self._channels.get(int(channel))
        return st.info if st is not None else None

    def wait(self) -> None:
        """Block cleanly until Ctrl+C (useful when keeping RTSP servers alive)."""
        try:
            while True:
                time.sleep(0.5)
        except KeyboardInterrupt:
            pass

    def __enter__(self) -> "Camera":
        return self.connect()

    def __exit__(self, *_exc: Any) -> None:
        self.disconnect()
