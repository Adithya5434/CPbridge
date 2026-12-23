"""Standalone lightweight RTSP/1.0 server supporting single & multi-path streams.

Supports:
- Multiple camera routes on a single TCP port (e.g. ``/ch0``, ``/ch1``, ..., ``/live``)
- OPTIONS, DESCRIBE, SETUP, PLAY, GET_PARAMETER, TEARDOWN
- RTP/AVP/TCP interleaved transport (RFC 2326 §10.12)
- RTP/AVP UDP unicast transport
- H.264 RTP packetization (RFC 6184: Single NAL + FU-A type 28)
- H.265/HEVC RTP packetization (RFC 7798: Single NAL + FU type 49)
"""

from __future__ import annotations

import base64
import hmac
import os
import random
import re
import socket
import struct
import threading
import time
from typing import Dict, List, Optional, Tuple
from urllib.parse import urlparse

from .demuxer import detect_codec_from_nalus, split_annexb_nalus
from .sdk import _dlog
from .sps import SPSAspectPatcher


MTU_PAYLOAD = 1380


def _packetize_h264(nalu: bytes) -> List[bytes]:
    if len(nalu) <= MTU_PAYLOAD:
        return [nalu]
    nal_hdr = nalu[0]
    nal_type = nal_hdr & 0x1F
    nri = nal_hdr & 0x60
    fu_indicator = nri | 28  # FU-A
    payload = nalu[1:]
    chunks: List[bytes] = []
    offset = 0
    total = len(payload)
    while offset < total:
        end = min(offset + MTU_PAYLOAD - 2, total)
        fu_header = nal_type
        if offset == 0:
            fu_header |= 0x80
        if end == total:
            fu_header |= 0x40
        chunks.append(bytes([fu_indicator, fu_header]) + payload[offset:end])
        offset = end
    return chunks


def _packetize_h265(nalu: bytes) -> List[bytes]:
    if len(nalu) <= MTU_PAYLOAD:
        return [nalu]
    if len(nalu) < 2:
        return [nalu]
    b0, b1 = nalu[0], nalu[1]
    nal_type = (b0 >> 1) & 0x3F
    fu_hdr0 = (b0 & 0x81) | (49 << 1)
    fu_hdr1 = b1
    payload = nalu[2:]
    chunks: List[bytes] = []
    offset = 0
    total = len(payload)
    while offset < total:
        end = min(offset + MTU_PAYLOAD - 3, total)
        fu_header = nal_type
        if offset == 0:
            fu_header |= 0x80
        if end == total:
            fu_header |= 0x40
        chunks.append(bytes([fu_hdr0, fu_hdr1, fu_header]) + payload[offset:end])
        offset = end
    return chunks


def _normalize_route_path(raw_url: str) -> str:
    parsed = urlparse(raw_url)
    p = (parsed.path or "/").rstrip("/")
    if p.endswith("/trackID=0"):
        p = p[: -len("/trackID=0")].rstrip("/")
    return p if p.startswith("/") else "/" + p


class _RTSPClientSession:
    def __init__(self, conn: socket.socket, addr: Tuple[str, int], server: "RTSPServer") -> None:
        self.conn = conn
        self.addr = addr
        self.server = server
        self.session_id = f"{random.randint(10000000, 99999999)}"
        self.playing = False
        self.closed = False
        self.feed: Optional["RTSPStreamFeed"] = None
        self.transport_mode = "tcp"
        self.interleaved_rtp = 0
        self.interleaved_rtcp = 1
        self.udp_sock: Optional[socket.socket] = None
        self.udp_target: Optional[Tuple[str, int]] = None
        self.rtcp_target: Optional[Tuple[str, int]] = None
        self.seq = random.randint(0, 65535)
        self.ssrc = random.randint(1, 0xFFFFFFFF)
        self.pkt_count = 0
        self.octet_count = 0
        self.send_lock = threading.Lock()
        self.wait_for_keyframe = True

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        self.playing = False
        try:
            self.conn.close()
        except OSError:
            pass
        if self.udp_sock is not None:
            try:
                self.udp_sock.close()
            except OSError:
                pass

    def send_rtp_packet(self, payload: bytes, timestamp_90k: int, marker: bool) -> bool:
        if self.closed or not self.playing:
            return False
        pt = 96 | (0x80 if marker else 0x00)
        rtp_hdr = struct.pack("!BBHII", 0x80, pt, self.seq & 0xFFFF, timestamp_90k & 0xFFFFFFFF, self.ssrc)
        self.seq = (self.seq + 1) & 0xFFFF
        pkt = rtp_hdr + payload

        with self.send_lock:
            if self.closed or not self.playing:
                return False
            try:
                if self.transport_mode == "tcp":
                    frame = struct.pack("!BBH", 0x24, self.interleaved_rtp, len(pkt)) + pkt
                    self.conn.sendall(frame)
                elif self.udp_sock and self.udp_target:
                    self.udp_sock.sendto(pkt, self.udp_target)
                self.pkt_count += 1
                self.octet_count += len(payload)
                return True
            except OSError as exc:
                _dlog(self.server.debug, "rtsp", f"RTP send error to {self.addr} ({exc}); closing client")
                self.close()
                return False

    def send_rtcp_sr(self, timestamp_90k: int) -> bool:
        """Send an RFC 3550 RTCP Sender Report (PT=200) to keep RTSP clients alive."""
        if self.closed or not self.playing:
            return False
        now_ntp = time.time() + 2208988800.0
        ntp_sec = int(now_ntp)
        ntp_frac = int((now_ntp - int(now_ntp)) * 4294967296.0) & 0xFFFFFFFF
        sr = struct.pack(
            "!BBHIIIIII",
            0x80,
            200,
            6,
            self.ssrc,
            ntp_sec & 0xFFFFFFFF,
            ntp_frac,
            timestamp_90k & 0xFFFFFFFF,
            self.pkt_count & 0xFFFFFFFF,
            self.octet_count & 0xFFFFFFFF,
        )
        with self.send_lock:
            if self.closed or not self.playing:
                return False
            try:
                if self.transport_mode == "tcp":
                    frame = struct.pack("!BBH", 0x24, self.interleaved_rtcp, len(sr)) + sr
                    self.conn.sendall(frame)
                elif self.udp_sock and self.rtcp_target:
                    self.udp_sock.sendto(sr, self.rtcp_target)
                return True
            except OSError:
                return False


class RTSPStreamFeed:
    """Single mount path (e.g. ``/ch0`` or ``/live``) served by an ``RTSPServer``."""

    def __init__(
        self,
        server: "RTSPServer",
        path: str,
        target_dar: Optional[Tuple[int, int]] = (16, 9),
    ) -> None:
        self._server = server
        self.path = path if path.startswith("/") else "/" + path
        self._codec: Optional[str] = None
        self._sps: Optional[bytes] = None
        self._pps: Optional[bytes] = None
        self._vps: Optional[bytes] = None
        self._sps_patcher = SPSAspectPatcher(target_dar)
        self._params_ready = threading.Event()
        self._start_wall = time.monotonic()
        self._last_tx_time = time.monotonic()
        self._last_sr_time = 0.0
        self._last_ts_90k: int = 0
        self._has_ts: bool = False
        self._last_raw_pts_ms: Optional[int] = None
        self._last_raw_wall: Optional[float] = None

    @property
    def url(self) -> str:
        return f"rtsp://{self._server.host}:{self._server.port}{self.path}"

    def set_target_dar(self, target_dar: Optional[Tuple[int, int]]) -> None:
        self._sps_patcher = SPSAspectPatcher(target_dar)

    def reset_clients_for_keyframe(self) -> None:
        for c in self._server._playing_clients_for(self):
            c.wait_for_keyframe = True

    def push_access_unit(self, annexb_data: bytes, codec_hint: Optional[str] = None, pts_ms: Optional[int] = None) -> None:
        nalus = split_annexb_nalus(annexb_data)
        if not nalus:
            return

        if codec_hint in ("h264", "hevc"):
            self._codec = codec_hint
        elif not self._codec:
            detected = detect_codec_from_nalus(nalus)
            if detected:
                self._codec = detected

        if not self._codec:
            return

        is_idr = False
        filtered_nalus: List[bytes] = []
        for nalu in nalus:
            if not nalu:
                continue
            if self._codec == "h264":
                ntype = nalu[0] & 0x1F
                if ntype == 7:
                    nalu = self._sps_patcher.patch_sps("h264", nalu)
                    self._sps = nalu
                elif ntype == 8:
                    self._pps = nalu
                elif ntype == 5:
                    is_idr = True
                if ntype in (1, 5, 6, 7, 8):
                    filtered_nalus.append(nalu)
            else:
                ntype = (nalu[0] >> 1) & 0x3F
                if ntype == 32:
                    self._vps = nalu
                elif ntype == 33:
                    nalu = self._sps_patcher.patch_sps("hevc", nalu)
                    self._sps = nalu
                elif ntype == 34:
                    self._pps = nalu
                elif ntype in (19, 20, 21):
                    is_idr = True
                if ntype <= 40:
                    filtered_nalus.append(nalu)

        if self._codec == "h264" and self._sps and self._pps:
            self._params_ready.set()
        elif self._codec == "hevc" and self._vps and self._sps and self._pps:
            self._params_ready.set()

        if not filtered_nalus:
            return

        now = time.monotonic()
        if not self._has_ts:
            ts_90k = int((now - self._start_wall) * 90000) & 0xFFFFFFFF
            self._has_ts = True
        else:
            wall_delta_ms = max(0.0, (now - (self._last_raw_wall or now)) * 1000.0)
            use_wall = False
            if pts_ms is not None and pts_ms > 0 and self._last_raw_pts_ms is not None:
                raw_delta_ms = pts_ms - self._last_raw_pts_ms
                if raw_delta_ms <= 0 or raw_delta_ms > max(5000.0, wall_delta_ms + 2000.0):
                    # Guard against DHAV ms_part glitches (+25s/+30s jumps) and
                    # demuxer resets after auto-reconnect (negative deltas).
                    use_wall = True
                else:
                    delta_90k = int(raw_delta_ms * 90)
            else:
                use_wall = True

            if use_wall:
                clamped_ms = max(1.0, min(wall_delta_ms, 100.0))
                delta_90k = max(90, int(clamped_ms * 90))
            ts_90k = (self._last_ts_90k + delta_90k) & 0xFFFFFFFF

        self._last_raw_pts_ms = pts_ms if (pts_ms is not None and pts_ms > 0) else None
        self._last_raw_wall = now
        self._last_ts_90k = ts_90k
        self._last_tx_time = now

        clients = self._server._playing_clients_for(self)
        if not clients:
            return

        param_nalus: List[bytes] = []
        if self._codec == "h264":
            if self._sps:
                param_nalus.append(self._sps)
            if self._pps:
                param_nalus.append(self._pps)
        else:
            if self._vps:
                param_nalus.append(self._vps)
            if self._sps:
                param_nalus.append(self._sps)
            if self._pps:
                param_nalus.append(self._pps)

        packetizer = _packetize_h264 if self._codec == "h264" else _packetize_h265

        for client in clients:
            if client.wait_for_keyframe:
                if not is_idr and self._params_ready.is_set():
                    continue
                client.wait_for_keyframe = False
                # Send an RTCP SR before the very first IDR's RTP packets so
                # FFmpeg/mpv/VLC can immediately anchor frame #1's PTS instead of
                # falling back to "No video PTS!".
                client.send_rtcp_sr(ts_90k)
                for pn in param_nalus:
                    for pkt in packetizer(pn):
                        client.send_rtp_packet(pkt, ts_90k, marker=False)

            total_nalus = len(filtered_nalus)
            for idx, nalu in enumerate(filtered_nalus):
                is_last_nalu = idx == total_nalus - 1
                rtp_payloads = packetizer(nalu)
                total_frags = len(rtp_payloads)
                for f_idx, rtp_payload in enumerate(rtp_payloads):
                    marker = is_last_nalu and (f_idx == total_frags - 1)
                    if not client.send_rtp_packet(rtp_payload, ts_90k, marker=marker):
                        break

    def send_keepalive(self) -> None:
        if not self._params_ready.is_set() or not self._codec:
            return
        clients = self._server._playing_clients_for(self)
        if not clients:
            return
        param_nalus = [n for n in (self._vps, self._sps, self._pps) if n] if self._codec == "hevc" else [n for n in (self._sps, self._pps) if n]
        packetizer = _packetize_h264 if self._codec == "h264" else _packetize_h265
        ts_90k = self._last_ts_90k
        for client in clients:
            client.send_rtcp_sr(ts_90k)
            if not client.wait_for_keyframe:
                for pn in param_nalus:
                    for pkt in packetizer(pn):
                        client.send_rtp_packet(pkt, ts_90k, marker=False)
        self._last_tx_time = time.monotonic()

    def build_sdp(self) -> str:
        self._params_ready.wait(timeout=5.0)
        codec = self._codec or "h264"
        lines = [
            "v=0",
            f"o=- 0 0 IN IP4 {self._server.host}",
            "s=CPbridge RTSP Stream",
            "c=IN IP4 0.0.0.0",
            "t=0 0",
            "a=control:*",
            "m=video 0 RTP/AVP 96",
        ]
        if codec == "h264":
            lines.append("a=rtpmap:96 H264/90000")
            if self._sps and self._pps:
                sprop = f"{base64.b64encode(self._sps).decode()},{base64.b64encode(self._pps).decode()}"
                lines.append(f"a=fmtp:96 packetization-mode=1;sprop-parameter-sets={sprop}")
            else:
                lines.append("a=fmtp:96 packetization-mode=1")
        else:
            lines.append("a=rtpmap:96 H265/90000")
            fmtp_parts = []
            if self._vps:
                fmtp_parts.append("sprop-vps=" + base64.b64encode(self._vps).decode())
            if self._sps:
                fmtp_parts.append("sprop-sps=" + base64.b64encode(self._sps).decode())
            if self._pps:
                fmtp_parts.append("sprop-pps=" + base64.b64encode(self._pps).decode())
            if fmtp_parts:
                lines.append("a=fmtp:96 " + ";".join(fmtp_parts))
        lines.append("a=control:trackID=0")
        return "\r\n".join(lines) + "\r\n"


class RTSPServer:
    """Thread-safe RTSP server supporting one or more camera paths on a single port."""

    _bind_lock = threading.Lock()

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 8554,
        path: str = "/live",
        target_dar: Optional[Tuple[int, int]] = (16, 9),
        debug: bool = False,
        username: Optional[str] = None,
        password: Optional[str] = None,
    ) -> None:
        self.host = host
        self.port = port
        self.path = path if path.startswith("/") else "/" + path
        self.debug = bool(debug)
        self.username = username
        self.password = password
        self._sock: Optional[socket.socket] = None
        self._running = False
        self._clients: List[_RTSPClientSession] = []
        self._clients_lock = threading.Lock()
        self._feeds_lock = threading.Lock()
        self._feeds: Dict[str, RTSPStreamFeed] = {}
        self._default_feed = RTSPStreamFeed(self, self.path, target_dar=target_dar)
        self._feeds[self.path] = self._default_feed

    def add_stream(self, path: str, target_dar: Optional[Tuple[int, int]] = (16, 9)) -> RTSPStreamFeed:
        norm = _normalize_route_path(path)
        with self._feeds_lock:
            feed = self._feeds.get(norm)
            if feed is None:
                feed = RTSPStreamFeed(self, norm, target_dar=target_dar)
                self._feeds[norm] = feed
            else:
                feed.set_target_dar(target_dar)
            return feed

    def remove_stream(self, path: str) -> None:
        norm = _normalize_route_path(path)
        with self._feeds_lock:
            feed = self._feeds.pop(norm, None)
        if feed is not None:
            with self._clients_lock:
                for c in list(self._clients):
                    if c.feed is feed:
                        c.close()

    def get_stream(self, req_url: str) -> Optional[RTSPStreamFeed]:
        norm = _normalize_route_path(req_url)
        with self._feeds_lock:
            if norm in self._feeds:
                return self._feeds[norm]
            if len(self._feeds) == 1 and norm == "/":
                return next(iter(self._feeds.values()))
            return None

    def set_target_dar(self, target_dar: Optional[Tuple[int, int]]) -> None:
        self._default_feed.set_target_dar(target_dar)

    @property
    def url(self) -> str:
        return self._default_feed.url

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def auth_enabled(self) -> bool:
        return bool(self.password)

    def start(self, auto_port: bool = False) -> None:
        if self._running:
            return
        with RTSPServer._bind_lock:
            ports_to_try = range(self.port, self.port + 200) if (auto_port and self.port > 0) else (self.port,)
            last_err: Optional[OSError] = None
            sock: Optional[socket.socket] = None
            for cand in ports_to_try:
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    if os.name == "nt":
                        if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                            s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                    else:
                        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                    s.bind((self.host, cand))
                    s.listen(16)
                    s.settimeout(0.5)
                    sock = s
                    self.port = int(s.getsockname()[1])
                    break
                except OSError as exc:
                    last_err = exc
                    try:
                        s.close()
                    except OSError:
                        pass
            if sock is None:
                assert last_err is not None
                raise last_err
            self._sock = sock
            self._running = True
        threading.Thread(target=self._accept_loop, daemon=True, name="RTSPAccept").start()
        threading.Thread(target=self._keepalive_loop, daemon=True, name="RTSPKeepalive").start()

    def _keepalive_loop(self) -> None:
        while self._running:
            time.sleep(2.0)
            now = time.monotonic()
            with self._feeds_lock:
                feeds = list(self._feeds.values())
            for feed in feeds:
                if now - feed._last_tx_time >= 4.0:
                    feed.send_keepalive()
                    feed._last_sr_time = now
                elif now - feed._last_sr_time >= 4.0:
                    for c in self._playing_clients_for(feed):
                        c.send_rtcp_sr(feed._last_ts_90k)
                    feed._last_sr_time = now

    def stop(self) -> None:
        self._running = False
        if self._sock:
            try:
                self._sock.close()
            except OSError:
                pass
        with self._clients_lock:
            for c in list(self._clients):
                c.close()
            self._clients.clear()

    def push_access_unit(self, annexb_data: bytes, codec_hint: Optional[str] = None, pts_ms: Optional[int] = None) -> None:
        self._default_feed.push_access_unit(annexb_data, codec_hint=codec_hint, pts_ms=pts_ms)

    def _playing_clients_for(self, feed: RTSPStreamFeed) -> List[_RTSPClientSession]:
        with self._clients_lock:
            return [c for c in self._clients if c.playing and not c.closed and c.feed is feed]

    def _accept_loop(self) -> None:
        assert self._sock is not None
        while self._running:
            try:
                conn, addr = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                conn.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            except OSError:
                pass
            client = _RTSPClientSession(conn, addr, self)
            _dlog(self.debug, "rtsp", f"Client connected from {addr[0]}:{addr[1]}")
            with self._clients_lock:
                self._clients.append(client)
            threading.Thread(target=self._handle_client, args=(client,), daemon=True).start()

    def _handle_client(self, client: _RTSPClientSession) -> None:
        buf = b""
        client.conn.settimeout(15.0)
        try:
            while self._running and not client.closed:
                try:
                    data = client.conn.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                buf += data

                while True:
                    while buf.startswith(b"$"):
                        if len(buf) < 4:
                            break
                        plen = struct.unpack_from("!H", buf, 2)[0]
                        if len(buf) < 4 + plen:
                            break
                        buf = buf[4 + plen :]
                    if buf.startswith(b"$"):
                        break

                    end = buf.find(b"\r\n\r\n")
                    if end < 0:
                        break
                    req_raw = buf[:end].decode("utf-8", errors="replace")
                    buf = buf[end + 4 :]

                    self._dispatch_rtsp(client, req_raw)
        except OSError as exc:
            _dlog(self.debug, "rtsp", f"Client {client.addr[0]}:{client.addr[1]} socket ended ({exc})")
        finally:
            _dlog(self.debug, "rtsp", f"Client disconnected {client.addr[0]}:{client.addr[1]}")
            client.close()
            with self._clients_lock:
                if client in self._clients:
                    self._clients.remove(client)

    def _check_auth(self, headers: Dict[str, str]) -> bool:
        """Verify HTTP Basic Authorization header when RTSP auth is configured."""
        if not self.password:
            return True
        auth = headers.get("authorization", "")
        if not auth.lower().startswith("basic "):
            return False
        token = auth[6:].strip()
        try:
            decoded = base64.b64decode(token).decode("utf-8")
        except Exception:
            return False
        if ":" not in decoded:
            return False
        user, pwd = decoded.split(":", 1)
        expected_user = self.username if self.username is not None else "admin"
        return hmac.compare_digest(user, expected_user) and hmac.compare_digest(pwd, self.password)

    def _dispatch_rtsp(self, client: _RTSPClientSession, req_raw: str) -> None:
        lines = req_raw.split("\r\n")
        if not lines:
            return
        parts = lines[0].split()
        if len(parts) < 2:
            return
        method, req_url = parts[0].upper(), parts[1]
        headers: Dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        cseq = headers.get("cseq", "1")

        def send_resp(status: str, extra_headers: List[str], body: bytes = b"") -> None:
            hdrs = [f"RTSP/1.0 {status}", f"CSeq: {cseq}"] + extra_headers
            if body:
                hdrs.append(f"Content-Length: {len(body)}")
            raw = ("\r\n".join(hdrs) + "\r\n\r\n").encode("ascii") + body
            with client.send_lock:
                client.conn.sendall(raw)

        if method == "OPTIONS":
            send_resp("200 OK", ["Public: OPTIONS, DESCRIBE, SETUP, PLAY, GET_PARAMETER, TEARDOWN"])
            return

        if not self._check_auth(headers):
            _dlog(self.debug, "rtsp", f"Unauthorized {method} {req_url} from {client.addr[0]}:{client.addr[1]}")
            send_resp("401 Unauthorized", ['WWW-Authenticate: Basic realm="CPbridge"'])
            return

        if method == "DESCRIBE":
            feed = self.get_stream(req_url)
            if feed is None:
                send_resp("404 Stream Not Found", [])
                return
            client.feed = feed
            sdp = feed.build_sdp().encode("utf-8")
            send_resp(
                "200 OK",
                [f"Content-Base: {req_url}/", "Content-Type: application/sdp"],
                sdp,
            )
        elif method == "SETUP":
            if client.feed is None:
                client.feed = self.get_stream(req_url)
            if client.feed is None:
                send_resp("404 Stream Not Found", [])
                return
            transport = headers.get("transport", "")
            if "interleaved=" in transport.lower() or "tcp" in transport.lower():
                m = re.search(r"interleaved=(\d+)-(\d+)", transport, re.I)
                rtp_ch = int(m.group(1)) if m else 0
                rtcp_ch = int(m.group(2)) if m else rtp_ch + 1
                client.transport_mode = "tcp"
                client.interleaved_rtp = rtp_ch
                client.interleaved_rtcp = rtcp_ch
                reply_transport = f"RTP/AVP/TCP;unicast;interleaved={rtp_ch}-{rtcp_ch}"
            else:
                m = re.search(r"client_port=(\d+)-(\d+)", transport, re.I)
                c_rtp = int(m.group(1)) if m else 50000
                c_rtcp = int(m.group(2)) if m else c_rtp + 1
                client.transport_mode = "udp"
                client.udp_sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    client.udp_sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
                except OSError:
                    pass
                client.udp_sock.bind(("0.0.0.0", 0))
                s_rtp = client.udp_sock.getsockname()[1]
                client.udp_target = (client.addr[0], c_rtp)
                client.rtcp_target = (client.addr[0], c_rtcp)
                reply_transport = f"RTP/AVP;unicast;client_port={c_rtp}-{c_rtcp};server_port={s_rtp}-{s_rtp+1}"

            send_resp(
                "200 OK",
                [
                    f"Transport: {reply_transport}",
                    f"Session: {client.session_id};timeout=60",
                ],
            )
        elif method == "PLAY":
            if client.feed is None:
                client.feed = self.get_stream(req_url)
            client.wait_for_keyframe = True
            client.playing = True
            _dlog(self.debug, "rtsp", f"PLAY {req_url} from {client.addr[0]}:{client.addr[1]} ({client.transport_mode})")
            send_resp(
                "200 OK",
                [
                    f"Session: {client.session_id}",
                    "Range: npt=0.000-",
                    f"RTP-Info: url={req_url};seq={client.seq}",
                ],
            )
        elif method == "GET_PARAMETER":
            send_resp("200 OK", [f"Session: {client.session_id}"])
        elif method == "TEARDOWN":
            _dlog(self.debug, "rtsp", f"TEARDOWN {req_url} from {client.addr[0]}:{client.addr[1]}")
            send_resp("200 OK", [f"Session: {client.session_id}"])
            client.close()
        else:
            send_resp("405 Method Not Allowed", [])
