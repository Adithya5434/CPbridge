"""Pure-Python InstaOn P2P/Relay and Dahua/CP Plus DVRIP (NetSDK) protocol client.

Implements both protocols natively using only Python's standard library — zero
proprietary DLLs, zero ``ctypes``, and zero external cryptography dependencies.
"""

from __future__ import annotations

import base64
from datetime import datetime
import hashlib
import hmac
import json
from pathlib import Path
import queue
import random
import re
import socket
import ssl
import struct
import sys
import threading
import time
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union
import uuid


DEFAULT_P2P_SERVERS: Tuple[Tuple[str, int, str, str], ...] = (
    ("instaonserver.com", 8800, "CD3zmkztC63QH3NomRczYTB9lv7KXEuo", "DuvCSF0EJcNIELdlJsgjXoXhh7m_kplc"),
    ("instaonserverctc.com", 8800, "fG6uM4eV9vS2dG3jU5aH7lZ7rU9dO9bK", "dS8dT3mS0uF4mX1fO3kA0kR5xB_cpcbc"),
)

_INFO_AES_KEY = b"kRjmsUB&ezmdGLL67H#$ojw@XflcaIaf"
_INFO_AES_IV = b"MydvJw*Iw1w&i^kk"


# --- Minimal pure-Python AES-OFB (for InstaOn <Info> / <LocalAddr> blobs) ---

_AES_SBOX = (
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
    0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0, 0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
    0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC, 0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
    0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A, 0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
    0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0, 0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
    0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B, 0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
    0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85, 0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
    0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5, 0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
    0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17, 0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
    0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88, 0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
    0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C, 0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
    0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9, 0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
    0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6, 0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
    0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E, 0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
    0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94, 0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
    0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68, 0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
)
_AES_RCON = (0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1B, 0x36)


def _xtime(a: int) -> int:
    return ((a << 1) ^ 0x1B) & 0xFF if a & 0x80 else a << 1


def _dlog(enabled: bool, tag: str, msg: str) -> None:
    if not enabled or sys.is_finalizing():
        return
    try:
        ts = datetime.now().strftime("%H:%M:%S.%f")[:-3]
        print(f"[{ts}] [cpbridge:{tag}] {msg}", file=sys.stderr, flush=True)
    except Exception:
        pass


def _aes_key_schedule(key: bytes) -> List[bytes]:
    nk = len(key) // 4
    nr = nk + 6
    words = [list(key[i * 4 : (i + 1) * 4]) for i in range(nk)]
    for i in range(nk, 4 * (nr + 1)):
        t = list(words[i - 1])
        if i % nk == 0:
            t = [_AES_SBOX[t[1]] ^ _AES_RCON[i // nk - 1], _AES_SBOX[t[2]], _AES_SBOX[t[3]], _AES_SBOX[t[0]]]
        elif nk == 8 and i % nk == 4:
            t = [_AES_SBOX[x] for x in t]
        words.append([words[i - nk][j] ^ t[j] for j in range(4)])
    return [bytes(sum(words[r * 4 : (r + 1) * 4], [])) for r in range(nr + 1)]


def _aes_encrypt_block(blk: bytes, round_keys: Sequence[bytes]) -> bytes:
    s = bytearray(blk[i] ^ round_keys[0][i] for i in range(16))
    nr = len(round_keys) - 1
    for r in range(1, nr + 1):
        s = bytearray(_AES_SBOX[x] for x in s)
        s[1], s[5], s[9], s[13] = s[5], s[9], s[13], s[1]
        s[2], s[6], s[10], s[14] = s[10], s[14], s[2], s[6]
        s[3], s[7], s[11], s[15] = s[15], s[3], s[7], s[11]
        if r < nr:
            for c in range(0, 16, 4):
                a, b, d, e = s[c], s[c + 1], s[c + 2], s[c + 3]
                t = a ^ b ^ d ^ e
                s[c] ^= t ^ _xtime(a ^ b)
                s[c + 1] ^= t ^ _xtime(b ^ d)
                s[c + 2] ^= t ^ _xtime(d ^ e)
                s[c + 3] ^= t ^ _xtime(e ^ a)
        rk = round_keys[r]
        for i in range(16):
            s[i] ^= rk[i]
    return bytes(s)


def _aes_ofb_decrypt(ciphertext: bytes, key: bytes, iv: bytes) -> bytes:
    rks = _aes_key_schedule(key)
    out = bytearray()
    cur = iv
    for i in range(0, len(ciphertext), 16):
        cur = _aes_encrypt_block(cur, rks)
        out.extend(a ^ b for a, b in zip(ciphertext[i : i + 16], cur))
    return bytes(out)


# --- InstaOn UDP signaling + PTCP-over-UDP + LHTS tunnel ---


def _wsse_headers(wsse_user: str, wsse_pass: str) -> str:
    nonce = str(random.randint(100000000, 2000000000))
    now = datetime.now().astimezone()
    tz = now.strftime("%z") or "+0000"
    created = f"{now.strftime('%Y-%m-%dT%H:%M:%S')}{tz[:3]}:{tz[3:]}"
    digest_in = f"{nonce}{created}DHP2P:{wsse_user}:{wsse_pass}".encode("utf-8")
    digest = base64.b64encode(hashlib.sha1(digest_in).digest()).decode("ascii")
    return (
        'Authorization: WSSE profile="UsernameToken"\r\n'
        f'X-WSSE: UsernameToken Username="{wsse_user}", PasswordDigest="{digest}", '
        f'Nonce="{nonce}", Created="{created}"\r\n'
    )


def _build_nf_request(
    method: str,
    path: str,
    cseq: int,
    wsse_user: str,
    wsse_pass: str,
    req_id: Optional[str] = None,
    body: str = "",
) -> bytes:
    lines = [
        f"{method} {path} HTTP/1.1",
        "X-Version: 6.7.15",
        "X-Sversion: 1.1.0",
    ]
    if req_id:
        lines.append(f"x-pcs-request-id: {req_id}")
    lines.append("X-ToUType: Client/KVMSProLite_Win")
    lines.append(f"CSeq: {cseq}")
    hdr = "\r\n".join(lines) + "\r\n" + _wsse_headers(wsse_user, wsse_pass)
    if body:
        body_b = body.encode("utf-8")
        hdr += f"Content-Type: \r\nContent-Length: {len(body_b)}\r\n\r\n"
        return hdr.encode("utf-8") + body_b
    return (hdr + "\r\n").encode("utf-8")


def _xml_tag(text: str, tag: str) -> str:
    m = re.search(rf"<{tag}>(.*?)</{tag}>", text, re.DOTALL)
    return m.group(1).strip() if m else ""


def _parse_host_port(addr_str: str) -> Tuple[str, int]:
    host, port_s = addr_str.rsplit(":", 1)
    return host.strip(), int(port_s.strip())


def _http_status(resp: str) -> int:
    first = resp.splitlines()[0] if resp else ""
    parts = first.split()
    if len(parts) >= 2 and parts[1].isdigit():
        return int(parts[1])
    return 0


def _udp_rpc(
    sock: socket.socket,
    addr: Tuple[str, int],
    pkt: bytes,
    expect_cseq: Optional[int] = None,
    timeout: float = 4.0,
) -> Tuple[str, Tuple[str, int]]:
    sock.settimeout(0.8)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        sock.sendto(pkt, addr)
        try:
            while time.monotonic() < deadline:
                data, from_addr = sock.recvfrom(8192)
                txt = data.decode("utf-8", errors="replace")
                if txt.startswith("HTTP/1.1 100"):
                    continue
                if expect_cseq is not None and f"CSeq: {expect_cseq}" not in txt:
                    continue
                return txt, from_addr
        except socket.timeout:
            continue
    raise TimeoutError(f"InstaOn UDP RPC timed out waiting for {addr}")


class _PTCPTunnel:
    """PTCP-over-UDP reliable stream + LHTS local TCP port-forwarder."""

    def __init__(
        self,
        udp_sock: socket.socket,
        agent_addr: Tuple[str, int],
        remote_port: int,
        debug: bool = False,
    ) -> None:
        self.udp = udp_sock
        self.agent_addr = agent_addr
        self.remote_port = remote_port
        self._debug = bool(debug)
        try:
            self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4 * 1024 * 1024)
            self.udp.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 1024 * 1024)
        except OSError:
            pass
        self.udp.connect(agent_addr)
        self.udp.settimeout(1.5)

        self._send_lock = threading.Lock()
        self._rx_lock = threading.Lock()
        self._seq = 0
        self._ack = 0
        self._remote_ack = 0
        self._ts_echo = 0
        self._t0 = time.monotonic()
        self._last_rx = time.monotonic()
        self._rx_pkts = 0
        self._tx_pkts = 0
        self._rx_bytes = 0
        self._closed = False
        self._tag_counter = random.randint(0x100000, 0xFFFFFF)
        self._channels: Dict[bytes, socket.socket] = {}
        self._conn_acks: Dict[bytes, threading.Event] = {}
        self._conn_ok: Dict[bytes, bool] = {}
        # [seq, end_seq, payload, last_sent, rto]
        self._unacked: List[List[object]] = []
        self._rx_ooo: Dict[int, bytes] = {}
        self._lhts_buf = bytearray()
        self._rx_q: "queue.Queue[Optional[bytes]]" = queue.Queue()

        # PTCP 3-way handshake
        syn = self._build_ptcp(self._seq, 0x0002, b"\x00\x03\x01\x00")
        self._seq = 4
        syn_deadline = time.monotonic() + 6.0
        handshake_ok = False
        while time.monotonic() < syn_deadline:
            self.udp.send(syn)
            try:
                pkt = self.udp.recv(4096)
            except socket.timeout:
                continue
            if len(pkt) < 24 or pkt[:4] != b"PTCP":
                continue
            _, rseq, rack, rflags, _, rts, _ = struct.unpack("!4sIIHHII", pkt[:24])
            if rflags & 2:
                self._ack = (rseq + max(4, len(pkt) - 24)) & 0xFFFFFFFF
                self._remote_ack = rack
                self._ts_echo = rts
                handshake_ok = True
                break
        if not handshake_ok:
            raise TimeoutError(f"PTCP handshake timed out with relay agent {agent_addr}")

        self.udp.send(self._build_ptcp(self._seq, 0x0000, b""))
        self.udp.settimeout(0.25)

        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(32)
        self.local_port: int = self._srv.getsockname()[1]

        threading.Thread(target=self._read_loop, name="InstaOn-PTCP-Rx", daemon=True).start()
        threading.Thread(target=self._dispatch_loop, name="InstaOn-LHTS-Tx", daemon=True).start()
        threading.Thread(target=self._accept_loop, name="InstaOn-Accept", daemon=True).start()
        threading.Thread(target=self._timer_loop, name="InstaOn-Timer", daemon=True).start()

    def _now_ts(self) -> int:
        return (int((time.monotonic() - self._t0) * 1000) + 0x4B0) & 0xFFFFFFFF

    def _build_ptcp(self, seq: int, flags: int, payload: bytes) -> bytes:
        hdr = struct.pack(
            "!4sIIHHII",
            b"PTCP",
            seq & 0xFFFFFFFF,
            self._ack & 0xFFFFFFFF,
            flags,
            0xFFFF,
            self._now_ts(),
            self._ts_echo,
        )
        return hdr + payload

    def _send_data(self, payload: bytes) -> None:
        with self._send_lock:
            if self._closed:
                return
            seq = self._seq
            end_seq = (seq + len(payload)) & 0xFFFFFFFF
            self._seq = end_seq
            pkt = self._build_ptcp(seq, 0x0000, payload)
            self._unacked.append([seq, end_seq, payload, time.monotonic(), 0.25])
            self._tx_pkts += 1
            try:
                self.udp.send(pkt)
            except OSError:
                pass

    def _build_sack_payload(self) -> bytes:
        """Build CPhonyTcp SACK hole descriptor payload (hdr[12]=1)."""
        with self._rx_lock:
            if not self._rx_ooo:
                return b""
            ack = self._ack & 0xFFFFFFFF
            segs = sorted(
                (
                    ((seq - ack) & 0xFFFFFFFF, len(data))
                    for seq, data in self._rx_ooo.items()
                    if 0 < ((seq - ack) & 0xFFFFFFFF) < 0x10000
                )
            )
        if not segs:
            return b""
        off0, ln0 = segs[0]
        holes = bytearray(struct.pack("<IHH", ack, 0, (off0 - 1) & 0xFFFF))
        prev_end = off0 + ln0
        for off, ln in segs[1:]:
            if off > prev_end:
                if off - 1 > 0xFFFF or 3 + len(holes) + 4 > 0xFF:
                    break
                holes.extend(struct.pack("<HH", prev_end & 0xFFFF, (off - 1) & 0xFFFF))
            if off + ln > prev_end:
                prev_end = off + ln
        total_len = 3 + len(holes)
        return bytes([total_len - 1, 0, len(holes)]) + bytes(holes)

    def _send_ack(self) -> None:
        with self._send_lock:
            if self._closed:
                return
            try:
                sack = self._build_sack_payload()
                flags = 0x0100 if sack else 0x0000
                self.udp.send(self._build_ptcp(self._seq, flags, sack))
            except OSError:
                pass

    def _send_lhts(self, ltype: int, tag: bytes, data: bytes) -> None:
        if not data:
            self._send_data(bytes([ltype, 0, 0, 0]) + tag)
            return
        for off in range(0, len(data), 1280):
            chunk = data[off : off + 1280]
            ln = len(chunk)
            lhdr = bytes([ltype, (ln >> 16) & 0xFF, (ln >> 8) & 0xFF, ln & 0xFF]) + tag
            self._send_data(lhdr + chunk)

    def _process_lhts_stream(self) -> None:
        buf = self._lhts_buf
        while len(buf) >= 12:
            ltype = buf[0]
            llen = (buf[1] << 16) | (buf[2] << 8) | buf[3]
            tag = bytes(buf[4:12])
            extra = 4 if ltype == 0x12 and llen == 0 else llen
            if len(buf) < 12 + extra:
                break
            payload = bytes(buf[12 : 12 + extra])
            del buf[: 12 + extra]

            if ltype == 0x12:
                ok = payload == b"CONN"
                self._conn_ok[tag] = ok
                if not ok:
                    _dlog(self._debug, "p2p", f"LHTS 0x12 DISC (remote refused channel tag={tag.hex()})")
                    cli = self._channels.pop(tag, None)
                    if cli is not None:
                        try:
                            cli.close()
                        except OSError:
                            pass
                ev = self._conn_acks.get(tag)
                if ev is not None:
                    ev.set()
            elif ltype == 0x10:
                cli = self._channels.get(tag)
                if cli is not None:
                    try:
                        cli.sendall(payload)
                    except OSError:
                        self._channels.pop(tag, None)
                        try:
                            cli.close()
                        except OSError:
                            pass
            elif ltype == 0x14:
                _dlog(self._debug, "p2p", f"LHTS 0x14 remote closed channel tag={tag.hex()}")
                cli = self._channels.pop(tag, None)
                if cli is not None:
                    try:
                        cli.close()
                    except OSError:
                        pass

    def _read_loop(self) -> None:
        try:
            while not self._closed:
                try:
                    pkt = self.udp.recv(8192)
                except socket.timeout:
                    continue
                except OSError as exc:
                    if not self._closed:
                        _dlog(self._debug, "p2p", f"PTCP UDP recv error: {exc}")
                    break
                if len(pkt) < 24 or pkt[:4] != b"PTCP":
                    continue
                self._last_rx = time.monotonic()
                self._rx_pkts += 1
                self._rx_bytes += len(pkt)
                _, rseq, rack, rflags, _, rts, _ = struct.unpack("!4sIIHHII", pkt[:24])
                data = pkt[24:]
                self._ts_echo = rts

                with self._send_lock:
                    self._remote_ack = rack
                    self._unacked = [
                        item
                        for item in self._unacked
                        if ((rack - int(item[1])) & 0xFFFFFFFF) >= 0x80000000
                    ]

                if rflags & 1:
                    self._ack = (rseq + max(1, len(data))) & 0xFFFFFFFF
                    self._send_ack()
                    _dlog(self._debug, "p2p", "PTCP received FIN from relay; closing tunnel")
                    break

                if data:
                    in_order = bytearray()
                    with self._rx_lock:
                        diff = (rseq - self._ack) & 0xFFFFFFFF
                        if diff == 0:
                            in_order.extend(data)
                            self._ack = (self._ack + len(data)) & 0xFFFFFFFF
                        elif diff >= 0x80000000:
                            overlap = (self._ack - rseq) & 0xFFFFFFFF
                            if overlap < len(data):
                                rem = data[overlap:]
                                in_order.extend(rem)
                                self._ack = (self._ack + len(rem)) & 0xFFFFFFFF
                        elif rseq not in self._rx_ooo:
                            self._rx_ooo[rseq] = data

                        while self._ack in self._rx_ooo:
                            nxt = self._rx_ooo.pop(self._ack)
                            in_order.extend(nxt)
                            self._ack = (self._ack + len(nxt)) & 0xFFFFFFFF
                    if in_order:
                        self._rx_q.put(bytes(in_order))
                    self._send_ack()
        finally:
            self._rx_q.put(None)
            self.close()

    def _dispatch_loop(self) -> None:
        while not self._closed:
            chunk = self._rx_q.get()
            if chunk is None:
                break
            self._lhts_buf.extend(chunk)
            self._process_lhts_stream()

    def _timer_loop(self) -> None:
        last_ping = time.monotonic()
        last_stats = time.monotonic()
        last_ooo_ack = time.monotonic()
        while not self._closed:
            time.sleep(0.08)
            now = time.monotonic()
            with self._send_lock:
                for item in self._unacked:
                    seq, _, pl, last_sent, rto = item
                    if now - float(last_sent) >= float(rto):
                        try:
                            self.udp.send(self._build_ptcp(int(seq), 0x0000, bytes(pl)))
                        except OSError:
                            break
                        item[3] = now
                        item[4] = min(1.5, float(rto) * 1.5)
                unacked_cnt = len(self._unacked)
            if self._rx_ooo and now - last_ooo_ack >= 0.24:
                last_ooo_ack = now
                self._send_ack()
            if now - last_stats >= 15.0:
                last_stats = now
                _dlog(
                    self._debug,
                    "p2p",
                    f"stats: rx_pkts={self._rx_pkts} tx_pkts={self._tx_pkts} rx_MB={self._rx_bytes / (1024*1024):.2f} unacked={unacked_cnt} rx_ooo={len(self._rx_ooo)} open_ch={len(self._channels)}",
                )
            if now - self._last_rx > 15.0:
                _dlog(self._debug, "p2p", "PTCP relay silent for >15s; closing dead tunnel")
                self.close()
                break
            if now - last_ping >= 5.0:
                last_ping = now
                self._send_lhts(0x13, b"\x00" * 8, b"")

    def _accept_loop(self) -> None:
        self._srv.settimeout(0.5)
        while not self._closed:
            try:
                cli, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            cli.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            try:
                cli.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 2 * 1024 * 1024)
            except OSError:
                pass
            cli.settimeout(2.0)
            self._tag_counter = (self._tag_counter + 1) & 0xFFFFFFFF
            tag = struct.pack("<II", self._tag_counter, 0)
            ev = threading.Event()
            self._conn_acks[tag] = ev
            self._conn_ok[tag] = False
            self._channels[tag] = cli
            conn_payload = struct.pack("!I", self.remote_port) + socket.inet_aton("127.0.0.1")
            self._send_lhts(0x11, tag, conn_payload)
            if not ev.wait(timeout=8.0) or not self._conn_ok.get(tag, False):
                self._channels.pop(tag, None)
                self._conn_acks.pop(tag, None)
                try:
                    cli.close()
                except OSError:
                    pass
                continue
            self._conn_acks.pop(tag, None)
            threading.Thread(
                target=self._pump_local,
                args=(cli, tag),
                name=f"InstaOn-Tx-{self._tag_counter}",
                daemon=True,
            ).start()

    def _pump_local(self, cli: socket.socket, tag: bytes) -> None:
        try:
            while not self._closed:
                try:
                    data = cli.recv(4096)
                except socket.timeout:
                    continue
                if not data:
                    break
                self._send_lhts(0x10, tag, data)
        except OSError:
            pass
        finally:
            had = self._channels.pop(tag, None)
            try:
                cli.close()
            except OSError:
                pass
            if had is not None and not self._closed:
                self._send_lhts(0x14, tag, b"")

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._rx_q.put_nowait(None)
        except Exception:
            pass
        try:
            with self._send_lock:
                try:
                    self.udp.send(self._build_ptcp(self._seq, 0x0001, b""))
                except OSError:
                    pass
        except Exception:
            pass
        try:
            self._srv.close()
        except OSError:
            pass
        for cli in list(self._channels.values()):
            try:
                cli.close()
            except OSError:
                pass
        self._channels.clear()
        try:
            self.udp.close()
        except OSError:
            pass


class InstaOnTunnel:
    """Pure-Python InstaOn P2P/Relay local TCP tunnel (127.0.0.1:<local_port>)."""

    def __init__(
        self,
        libs_dir: Optional[Union[str, Path]] = None,
        p2p_servers: Optional[Sequence[Tuple[str, int, str, str]]] = None,
        debug: bool = False,
    ) -> None:
        self.libs_dir = Path(libs_dir) if libs_dir is not None else None
        self._p2p_servers = tuple(p2p_servers) if p2p_servers is not None else DEFAULT_P2P_SERVERS
        self._debug = bool(debug)
        self._server: Optional[Tuple[str, int, str, str]] = None
        self._ptcp: Optional[_PTCPTunnel] = None
        self._sn: Optional[str] = None
        self._local_port: int = 0
        self._cseq = random.randint(100, 100000)

    @property
    def is_alive(self) -> bool:
        return self._ptcp is not None and not self._ptcp._closed

    def _next_cseq(self) -> int:
        self._cseq += 1
        return self._cseq

    def init(self) -> None:
        last_err = ""
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.bind(("0.0.0.0", 0))
        try:
            for host, port, app_key, wsse_user in self._p2p_servers:
                try:
                    ips = list(dict.fromkeys(socket.gethostbyname_ex(host)[2]))
                except OSError as exc:
                    last_err = str(exc)
                    continue
                if not ips:
                    continue
                _dlog(self._debug, "p2p", f"Probing {host}:{port} across {len(ips)} DNS IP(s)")
                # Probe all resolved DNS IPs in parallel across two waves so a single
                # unreachable A-record never stalls initialization.
                for _wave in range(2):
                    seq = self._next_cseq()
                    pkt = _build_nf_request("NFGET", "/probe/p2psrv", seq, wsse_user, app_key)
                    for ip in ips:
                        try:
                            sock.sendto(pkt, (ip, port))
                        except OSError as exc:
                            last_err = str(exc)
                    sock.settimeout(1.5)
                    wave_deadline = time.monotonic() + 1.5
                    while time.monotonic() < wave_deadline:
                        try:
                            data, from_addr = sock.recvfrom(4096)
                        except socket.timeout:
                            break
                        txt = data.decode("utf-8", errors="replace")
                        if f"CSeq: {seq}" in txt and _http_status(txt) == 200:
                            self._server = (from_addr[0], port, app_key, wsse_user)
                            _dlog(self._debug, "p2p", f"Selected P2P directory {from_addr[0]}:{port}")
                            return
                        if txt:
                            last_err = txt.splitlines()[0]
                    if not last_err:
                        last_err = f"Timed out waiting for {host}:{port}"
        finally:
            try:
                sock.close()
            except OSError:
                pass
        raise RuntimeError(f"InstaOn_Init failed (last error={last_err})")

    def connect(
        self,
        serial_number: str,
        username: str,
        password: str,
        remote_port: int = 25001,
        timeout_sec: float = 15.0,
    ) -> int:
        if self._server is None:
            self.init()
        assert self._server is not None
        srv_ip, srv_port, app_key, wsse_user = self._server
        srv_addr = (srv_ip, srv_port)
        deadline = time.monotonic() + timeout_sec

        sig_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sig_udp.bind(("0.0.0.0", 0))
        rel_udp: Optional[socket.socket] = None
        try:
            # 1. Resolve device's registration server (US) and verify device online
            seq = self._next_cseq()
            resp, _ = _udp_rpc(
                sig_udp,
                srv_addr,
                _build_nf_request("NFGET", f"/online/p2psrv/{serial_number}", seq, wsse_user, app_key),
                seq,
                timeout=min(4.0, max(1.5, deadline - time.monotonic())),
            )
            us_str = _xml_tag(resp, "US")
            if not us_str:
                raise RuntimeError(f"InstaOn device {serial_number} offline or unreachable (no US)")
            us_addr = _parse_host_port(us_str)
            _dlog(self._debug, "p2p", f"SN={serial_number} US={us_addr[0]}:{us_addr[1]}; probing online...")

            online = False
            while time.monotonic() < deadline:
                seq = self._next_cseq()
                try:
                    resp, _ = _udp_rpc(
                        sig_udp,
                        us_addr,
                        _build_nf_request("NFGET", f"/probe/device/{serial_number}", seq, wsse_user, app_key),
                        seq,
                        timeout=min(2.5, max(0.8, deadline - time.monotonic())),
                    )
                    if _http_status(resp) == 200:
                        online = True
                        break
                except TimeoutError:
                    pass
                time.sleep(0.35)
            if not online:
                raise RuntimeError(f"InstaOn device {serial_number} offline or unreachable")
            _dlog(self._debug, "p2p", f"Device {serial_number} online; fetching encrypted info")

            # 2. Fetch and decrypt device info (randsalt + ports)
            seq = self._next_cseq()
            resp, _ = _udp_rpc(
                sig_udp,
                us_addr,
                _build_nf_request("NFGET", f"/info/device/{serial_number}", seq, wsse_user, app_key),
                seq,
                timeout=min(4.0, max(1.5, deadline - time.monotonic())),
            )
            info_b64 = _xml_tag(resp, "Info")
            if not info_b64:
                raise RuntimeError(f"InstaOn device {serial_number} returned no <Info>")
            raw_info = _aes_ofb_decrypt(base64.b64decode(info_b64), _INFO_AES_KEY, _INFO_AES_IV)
            jend = raw_info.rfind(b"}")
            info = json.loads(raw_info[: jend + 1].decode("utf-8"))
            randsalt = str(info.get("randsalt", ""))
            privport = int(info.get("privport", 0) or 0)
            rtspport = int(info.get("rtspport", 0) or 0)
            target_remote_port = remote_port
            if remote_port == 25001 and privport > 0:
                target_remote_port = privport
            elif remote_port == 554 and rtspport > 0:
                target_remote_port = rtspport

            # 3. Allocate relay & relay agent on relay UDP socket (retry fresh relay on unreachable node)
            rel_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            rel_udp.bind(("0.0.0.0", 0))

            last_relay_err: Optional[Exception] = None
            agent_str = ""
            agent_addr: Optional[Tuple[str, int]] = None
            req_id = uuid.uuid4().hex
            for relay_attempt in range(3):
                req_id = uuid.uuid4().hex
                try:
                    seq = self._next_cseq()
                    resp, _ = _udp_rpc(
                        rel_udp,
                        srv_addr,
                        _build_nf_request("NFGET", "/online/relay", seq, wsse_user, app_key, req_id=req_id),
                        seq,
                        timeout=min(3.0, max(1.2, deadline - time.monotonic())),
                    )
                    relay_addr = _parse_host_port(_xml_tag(resp, "Address"))

                    seq = self._next_cseq()
                    resp, _ = _udp_rpc(
                        rel_udp,
                        relay_addr,
                        _build_nf_request(
                            "NFPOST",
                            "/relay/agent",
                            seq,
                            wsse_user,
                            app_key,
                            req_id=req_id,
                            body=f"<body><Dev>{serial_number}</Dev></body>",
                        ),
                        seq,
                        timeout=min(3.0, max(1.2, deadline - time.monotonic())),
                    )
                    agent_str = _xml_tag(resp, "Agent")
                    token = _xml_tag(resp, "Token")
                    agent_addr = _parse_host_port(agent_str)

                    seq = self._next_cseq()
                    _udp_rpc(
                        rel_udp,
                        agent_addr,
                        _build_nf_request(
                            "NFPOST",
                            f"/relay/start/{token}",
                            seq,
                            wsse_user,
                            app_key,
                            req_id=req_id,
                            body=f"<body><Dev>{serial_number}</Dev><Client>:0</Client></body>",
                        ),
                        seq,
                        timeout=min(3.0, max(1.2, deadline - time.monotonic())),
                    )
                    break
                except (TimeoutError, RuntimeError) as exc:
                    last_relay_err = exc
                    _dlog(self._debug, "p2p", f"Relay setup attempt {relay_attempt + 1} failed ({exc}); retrying")
                    if time.monotonic() >= deadline or relay_attempt >= 2:
                        raise
            assert agent_addr is not None

            # 4. Ask device to join relay channel (signed with DevAuth)
            ts = str(int(time.time()))
            nonce = str(random.randint(100000000, 999999999))
            realm_key = (
                hashlib.md5(f"{username}:Login to {randsalt}:{password}".encode("utf-8"))
                .hexdigest()
                .upper()
                .encode("ascii")
            )
            devauth = base64.b64encode(
                hmac.new(realm_key, (nonce + ts).encode("ascii"), hashlib.sha256).digest()
            ).decode("ascii")
            rc_body = (
                f"<body><CreateDate>{ts}</CreateDate><DevAuth>{devauth}</DevAuth>"
                f"<Nonce>{nonce}</Nonce><RandSalt>{randsalt}</RandSalt>"
                f"<UserName>{username}</UserName><sVersion>1.1.0</sVersion>"
                f"<agentAddr>{agent_str}</agentAddr></body>"
            )
            seq = self._next_cseq()
            rc_pkt = _build_nf_request(
                "NFPOST",
                f"/device/{serial_number}/relay-channel",
                seq,
                wsse_user,
                app_key,
                req_id=req_id,
                body=rc_body,
            )
            rel_udp.settimeout(1.2)
            rc_ok = False
            while time.monotonic() < deadline:
                rel_udp.sendto(rc_pkt, srv_addr)
                try:
                    while time.monotonic() < deadline:
                        data, _ = rel_udp.recvfrom(8192)
                        txt = data.decode("utf-8", errors="replace")
                        if txt.startswith("HTTP/1.1 100"):
                            continue
                        if f"CSeq: {seq}" in txt or "200 Server Nat Info" in txt:
                            rc_ok = _http_status(txt) == 200
                            break
                    if rc_ok:
                        break
                except socket.timeout:
                    continue
            if not rc_ok:
                raise RuntimeError(f"InstaOn_Connect failed for {serial_number} remote_port={target_remote_port}")

            # 5. Start PTCP-over-UDP + LHTS local forwarder (transfers ownership of rel_udp)
            self._ptcp = _PTCPTunnel(rel_udp, agent_addr, target_remote_port, debug=self._debug)
            rel_udp = None
            self._sn = serial_number
            self._local_port = self._ptcp.local_port
            _dlog(
                self._debug,
                "p2p",
                f"PTCP/LHTS tunnel ready at 127.0.0.1:{self._local_port} -> remote_port={target_remote_port} (agent={agent_addr[0]}:{agent_addr[1]})",
            )
            return self._local_port
        except Exception:
            if rel_udp is not None:
                try:
                    rel_udp.close()
                except OSError:
                    pass
            raise
        finally:
            try:
                sig_udp.close()
            except OSError:
                pass

    def close(self) -> None:
        if self._ptcp is not None:
            try:
                self._ptcp.close()
            except Exception:
                pass
            self._ptcp = None
        self._sn = None
        self._local_port = 0


# --- Pure-Python Dahua / CP Plus DVRIP (NetSDK) client ---


class NetSDKError(RuntimeError):
    """Error raised when a DVRIP / NetSDK operation fails."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(message)
        self.code = code


def _dahua_h8(password: str) -> str:
    digest = hashlib.md5(password.encode("utf-8")).digest()
    out: List[str] = []
    for i in range(8):
        c = (digest[2 * i] + digest[2 * i + 1]) % 62
        if c <= 9:
            out.append(chr(c + 0x30))
        elif c <= 35:
            out.append(chr(c + 0x37))
        else:
            out.append(chr(c + 0x3D))
    return "".join(out)


def _dahua_hash64(username: str, password: str, realm: str, rnd: str) -> str:
    md5u = lambda s: hashlib.md5(s.encode("utf-8")).hexdigest().upper()
    part1 = md5u(f"{username}:{rnd}:{md5u(f'{username}:{realm}:{password}')}")
    part2 = md5u(f"{username}:{rnd}:{_dahua_h8(password)}")
    return part1 + part2


def _recv_exact(sock: socket.socket, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise EOFError("DVRIP socket closed")
        buf.extend(chunk)
    return bytes(buf)


def _recv_dvrip(sock: socket.socket) -> Tuple[bytes, bytes]:
    hdr = _recv_exact(sock, 32)
    extlen = struct.unpack_from("<I", hdr, 4)[0]
    body = _recv_exact(sock, extlen) if extlen else b""
    return hdr, body


def _make_dvrip_hdr(
    cmd: int,
    extlen: int = 0,
    b8: bytes = b"\x00\x00\x00\x00",
    b16: bytes = b"\x00\x00\x00\x00",
) -> bytes:
    hdr = bytearray(32)
    hdr[0] = cmd
    struct.pack_into("<I", hdr, 4, extlen)
    hdr[8:12] = b8
    hdr[16:20] = b16
    return bytes(hdr)


def _parse_kv_body(body: bytes) -> Dict[str, str]:
    out: Dict[str, str] = {}
    for line in body.decode("utf-8", errors="replace").splitlines():
        if ":" in line:
            k, v = line.split(":", 1)
            out[k.strip()] = v.strip()
    return out


class NetSDKClient:
    """Pure-Python Dahua/CP Plus DVRIP client for live stream & channel acquisition."""

    def __init__(self, libs_dir: Optional[Union[str, Path]] = None, debug: bool = False) -> None:
        self.libs_dir = Path(libs_dir) if libs_dir is not None else None
        self._debug = bool(debug)
        self._initialized = False
        self._ip: str = ""
        self._port: int = 0
        self._use_tls: bool = False
        self._p2p_tunnel: bool = False
        self._ctrl_sock: Optional[socket.socket] = None
        self._ctrl_lock = threading.Lock()
        self._tx_id: int = 10
        self._session_id: int = 0
        self._login_id: int = 0
        self._disconnected: bool = False
        self._device_channel_count: int = 0
        self._realplay_lock = threading.Lock()
        self._keepalive_stop = threading.Event()
        self._keepalive_thread: Optional[threading.Thread] = None
        self._next_real_handle: int = 1
        # real_handle -> (channel, stream_idx, conn_id, sock, stop_event, thread)
        self._real_streams: Dict[
            int,
            Tuple[int, int, str, socket.socket, threading.Event, threading.Thread],
        ] = {}

    @property
    def is_connected(self) -> bool:
        return bool(self._login_id) and self._ctrl_sock is not None and not self._disconnected

    def init(self) -> None:
        self._initialized = True

    def _next_tx(self) -> int:
        self._tx_id += 1
        return self._tx_id

    def _open_socket(self, tls: bool, timeout: float = 10.0) -> socket.socket:
        raw = socket.create_connection((self._ip, self._port), timeout=timeout)
        try:
            raw.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        except OSError:
            pass
        if not tls:
            return raw
        raw.sendall(bytes.fromhex("ae07006000000000000000000000000000000000000000000502000100002b00"))
        _recv_dvrip(raw)
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        return ctx.wrap_socket(raw)

    def _ctrl_rpc(self, cmd: int, body: bytes = b"", b8: bytes = b"\x00\x00\x00\x00") -> Tuple[bytes, bytes]:
        with self._ctrl_lock:
            sock = self._ctrl_sock
            if sock is None or self._disconnected:
                raise NetSDKError(0x80000055, "Not logged in or session disconnected")
            try:
                sock.sendall(_make_dvrip_hdr(cmd, len(body), b8=b8) + body)
                return _recv_dvrip(sock)
            except TimeoutError as exc:
                raise NetSDKError(0x80000055, f"DVRIP control RPC timed out: {exc}") from exc
            except (OSError, EOFError, ssl.SSLError) as exc:
                self._disconnected = True
                raise NetSDKError(0x80000055, f"DVRIP control connection error: {exc}") from exc

    def login(self, ip: str, port: int, username: str, password: str, p2p_tunnel: bool = False) -> int:
        self.init()
        self._ip = ip
        self._port = int(port)
        self._p2p_tunnel = bool(p2p_tunnel)

        last_err: Optional[Exception] = None
        for attempt in range(2 if p2p_tunnel else 1):
            for try_tls in (False, True):
                sock: Optional[socket.socket] = None
                try:
                    _dlog(self._debug, "dvrip", f"Connecting to {ip}:{port} (tls={try_tls}, attempt={attempt + 1})")
                    sock = self._open_socket(tls=try_tls, timeout=10.0 if try_tls else 3.5)
                    cmd = 0xAE if try_tls else 0xA0
                    chal_tail = "0502000100002b00" if try_tls else "050209010000a1aa"
                    sock.sendall(bytes([cmd, 5, 0, 0x60]) + bytes(20) + bytes.fromhex(chal_tail))
                    hdr, body = _recv_dvrip(sock)
                    sock.settimeout(10.0)
                    kv = _parse_kv_body(body)
                    realm = kv.get("Realm", "")
                    rnd = kv.get("Random", "")
                    if not realm or not rnd:
                        raise NetSDKError(0x80000066, "Missing Realm/Random challenge from device")

                    h64 = _dahua_hash64(username, password, realm, rnd)
                    cred = f"{username}&&{h64}".encode("utf-8")
                    auth_tail = "0502000800002b00" if try_tls else "050209080000a1aa"
                    sock.sendall(
                        bytes([cmd, 5, 0, 0x60])
                        + struct.pack("<I", len(cred))
                        + bytes(16)
                        + bytes.fromhex(auth_tail)
                        + cred
                    )
                    lhdr, lbody = _recv_dvrip(sock)
                    # lhdr[8] == 0 means login succeeded; non-zero indicates auth/lock error
                    if lhdr[8] != 0:
                        err_code = 0x80000000 | lhdr[8]
                        if lhdr[8] == 1:
                            raise NetSDKError(err_code, "Login failed: invalid username or password")
                        if lhdr[8] == 2:
                            raise NetSDKError(err_code, "Login failed: account locked")
                        raise NetSDKError(err_code, f"Login rejected by device (status=0x{lhdr[8]:02x})")

                    sess = struct.unpack_from("<I", lhdr, 16)[0]
                    if not sess:
                        raise NetSDKError(0x80000066, "Login returned zero session id")

                    self._ctrl_sock = sock
                    self._use_tls = try_tls
                    self._session_id = sess
                    self._login_id = sess
                    self._disconnected = False
                    self._start_keepalive()
                    _dlog(self._debug, "dvrip", f"Login OK (session=0x{sess:08x}, tls={try_tls})")

                    # Initialize session capabilities and channel count
                    for p_cmd, p_arg in ((0xA4, 1), (0xA4, 7), (0xA1, 0), (0xA4, 2)):
                        try:
                            self._ctrl_rpc(p_cmd, b8=struct.pack("<I", p_arg) if p_cmd == 0xA4 else b"\x00" * 4)
                        except NetSDKError:
                            pass
                    try:
                        _, cfg_body = self._ctrl_rpc(
                            0xF4,
                            b"TransactionID:1\r\nMethod:GetParameterValues\r\nParameterName:Dahua.Device.Decode.Cfg\r\n\r\n",
                        )
                        cfg_kv = _parse_kv_body(cfg_body)
                        if "nChannelNum" in cfg_kv:
                            self._device_channel_count = int(cfg_kv["nChannelNum"] or 0)
                    except Exception:
                        pass
                    return self._login_id
                except NetSDKError as exc:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                    if exc.code not in (0x80000066, 0x80000055, 0x8000040A):
                        raise
                    last_err = exc
                except (OSError, EOFError, TimeoutError, ssl.SSLError) as exc:
                    if sock is not None:
                        try:
                            sock.close()
                        except OSError:
                            pass
                    last_err = exc
            if attempt == 0 and p2p_tunnel:
                time.sleep(1.0)

        raise NetSDKError(0x80000066, f"DVRIP login failed for {ip}:{port} ({last_err})")

    def query_channels(self, max_channels: int = 64, timeout_ms: int = 5000) -> List[Dict[str, object]]:
        """Query live channel indices and names directly from the connected NVR/camera."""
        if not self.is_connected:
            raise NetSDKError(0x80000055, "Not logged in or session disconnected")
        _, body = self._ctrl_rpc(0xA8, b8=struct.pack("<I", 1))
        raw_text = body.decode("utf-8", errors="replace").rstrip("\x00")
        if raw_text:
            names = raw_text.split("&&")
            if names and len(names) > 0:
                _dlog(self._debug, "dvrip", f"query_channels returned {len(names[:max_channels])} channel(s)")
                return [
                    {"channel": idx, "name": (name.strip() or f"Channel {idx + 1}")}
                    for idx, name in enumerate(names[:max_channels])
                ]
        if self._device_channel_count > 0:
            return [{"channel": i, "name": f"Channel {i + 1}"} for i in range(self._device_channel_count)]
        return [{"channel": 0, "name": "Channel 1"}]

    def _start_keepalive(self) -> None:
        self._keepalive_stop.clear()
        if self._keepalive_thread is not None and self._keepalive_thread.is_alive():
            return

        def _ka_loop() -> None:
            ka_body = b"TransactionID:1\r\nMethod:GetParameterValues\r\nParameterName:Dahua.Device.Decode.Cfg\r\n\r\n"
            consecutive_timeouts = 0
            while not self._keepalive_stop.wait(15.0):
                if not self.is_connected:
                    break
                try:
                    self._ctrl_rpc(0xF4, ka_body)
                    consecutive_timeouts = 0
                except NetSDKError as exc:
                    if not self.is_connected or self._keepalive_stop.is_set():
                        if not self._keepalive_stop.is_set():
                            _dlog(self._debug, "dvrip", f"Keepalive failed ({exc}); marking disconnected")
                        break
                    consecutive_timeouts += 1
                    _dlog(self._debug, "dvrip", f"Keepalive timeout #{consecutive_timeouts} ({exc})")
                    if consecutive_timeouts >= 2:
                        self._disconnected = True
                        _dlog(self._debug, "dvrip", "Keepalive failed twice; marking disconnected")
                        break

        self._keepalive_thread = threading.Thread(
            target=_ka_loop,
            name="DVRIP-Keepalive",
            daemon=True,
        )
        self._keepalive_thread.start()

    def start_realplay(
        self,
        channel: int,
        stream_type: int,
        on_data: Callable[[bytes], None],
        on_close: Optional[Callable[[], None]] = None,
    ) -> int:
        """Start streaming a 0-based channel. stream_type: 0=main (HD), 1=substream (SD)."""
        if not self.is_connected:
            raise NetSDKError(0x80000055, "Not logged in or session disconnected")

        stream_idx = 0 if stream_type == 0 else 1
        with self._realplay_lock:
            if not self.is_connected:
                raise NetSDKError(0x80000055, "Not logged in or session disconnected")

            # 1. Allocate passive subchannel on control connection
            tx_add = self._next_tx()
            add_req = (
                f"TransactionID:{tx_add}\r\n"
                "Method:AddObject\r\n"
                "ParameterName:Dahua.Device.Network.ControlConnection.Passive\r\n"
                "ConnectProtocol:0\r\n\r\n"
            ).encode("utf-8")
            _, add_resp = self._ctrl_rpc(0xF4, add_req)
            add_kv = _parse_kv_body(add_resp)
            conn_id = add_kv.get("ConnectionID", "")
            if add_kv.get("FaultCode") != "OK" or not conn_id:
                raise NetSDKError(0x80000055, f"AddObject Passive failed: {add_kv}")
            _dlog(self._debug, "dvrip", f"start_realplay ch={channel} stream={stream_idx} conn_id={conn_id}")

            # 2. Open media subchannel TCP socket & AckSubChannel (always plaintext TCP)
            try:
                data_sock = self._open_socket(tls=False, timeout=10.0)
            except (OSError, TimeoutError) as exc:
                raise NetSDKError(0x80000055, f"Subchannel connect failed: {exc}") from exc
            try:
                ack_req = (
                    f"TransactionID:0\r\n"
                    "Method:GetParameterNames\r\n"
                    "ParameterName:Dahua.Device.Network.ControlConnection.AckSubChannel\r\n"
                    f"SessionID:{self._session_id}\r\n"
                    f"ConnectionID:{conn_id}\r\n"
                    "Encrypt:0\r\n\r\n"
                ).encode("utf-8")
                try:
                    data_sock.sendall(_make_dvrip_hdr(0xF4, len(ack_req)) + ack_req)
                    _, ack_resp = _recv_dvrip(data_sock)
                except (OSError, EOFError, TimeoutError) as exc:
                    raise NetSDKError(0x80000055, f"AckSubChannel socket error: {exc}") from exc
                ack_kv = _parse_kv_body(ack_resp)
                if ack_kv.get("FaultCode") != "OK":
                    raise NetSDKError(0x80000055, f"AckSubChannel failed: {ack_kv}")

                # 3. Start Monitor stream on control connection
                tx_mon = self._next_tx()
                mon_req = (
                    f"TransactionID:{tx_mon}\r\n"
                    "Method:GetParameterNames\r\n"
                    "ParameterName:Dahua.Device.Network.Monitor.General\r\n"
                    f"channel:{int(channel)}\r\n"
                    "state:1\r\n"
                    f"ConnectionID:{conn_id}\r\n"
                    f"stream:{stream_idx}\r\n\r\n"
                ).encode("utf-8")
                _, mon_resp = self._ctrl_rpc(0xF4, mon_req)
                mon_kv = _parse_kv_body(mon_resp)
                if mon_kv.get("FaultCode") != "OK":
                    fault = mon_kv.get("FaultCode", "Unknown")
                    raise NetSDKError(
                        0x8000040A,
                        f"Channel {channel} stream={stream_idx} failed: {fault}",
                    )
            except Exception:
                try:
                    data_sock.close()
                except OSError:
                    pass
                try:
                    tx_del = self._next_tx()
                    del_req = (
                        f"TransactionID:{tx_del}\r\n"
                        "Method:DeleteObject\r\n"
                        "ParameterName:Dahua.Device.Network.ControlConnection.Passive\r\n"
                        f"ConnectionID:{conn_id}\r\n\r\n"
                    ).encode("utf-8")
                    self._ctrl_rpc(0xF4, del_req)
                except Exception:
                    pass
                raise

            real_handle = self._next_real_handle
            self._next_real_handle += 1
            stop_ev = threading.Event()
            data_sock.settimeout(2.0)

            def _recv_stream_exact(n: int) -> bytes:
                buf = bytearray()
                while len(buf) < n and not stop_ev.is_set():
                    try:
                        chunk = data_sock.recv(n - len(buf))
                    except socket.timeout:
                        if time.monotonic() - last_rx_ref[0] > 20.0:
                            raise TimeoutError("Stream stalled (>20s without data)")
                        continue
                    if not chunk:
                        raise EOFError("DVRIP stream socket closed")
                    last_rx_ref[0] = time.monotonic()
                    buf.extend(chunk)
                return bytes(buf)

            last_rx_ref = [time.monotonic()]
            rx_bytes_ref = [0]

            def _stream_reader() -> None:
                try:
                    while not stop_ev.is_set():
                        nonlocal_last = last_rx_ref[0]
                        if time.monotonic() - nonlocal_last > 20.0:
                            _dlog(self._debug, "dvrip", f"Stream ch={channel} stalled (>20s no data); closing")
                            break
                        hdr = _recv_stream_exact(32)
                        if stop_ev.is_set() or len(hdr) < 32:
                            break
                        extlen = struct.unpack_from("<I", hdr, 4)[0]
                        payload = _recv_stream_exact(extlen) if extlen else b""
                        if hdr[0] == 0xBC and payload:
                            rx_bytes_ref[0] += len(payload)
                            on_data(payload)
                except (OSError, EOFError, TimeoutError) as exc:
                    if not stop_ev.is_set():
                        _dlog(
                            self._debug,
                            "dvrip",
                            f"Stream ch={channel} reader ended after {rx_bytes_ref[0] / 1024:.1f} KB ({exc})",
                        )
                finally:
                    self._real_streams.pop(real_handle, None)
                    try:
                        data_sock.close()
                    except OSError:
                        pass
                    if not stop_ev.is_set() and on_close is not None:
                        try:
                            on_close()
                        except Exception:
                            pass

            th = threading.Thread(
                target=_stream_reader,
                name=f"DVRIP-Stream-ch{channel}-{real_handle}",
                daemon=True,
            )
            self._real_streams[real_handle] = (int(channel), stream_idx, conn_id, data_sock, stop_ev, th)
            th.start()
            return real_handle

    def stop_realplay(self, real_handle: int) -> None:
        entry = self._real_streams.pop(real_handle, None)
        if entry is None:
            return
        channel, stream_idx, conn_id, data_sock, stop_ev, th = entry
        stop_ev.set()
        if self.is_connected:
            try:
                tx1 = self._next_tx()
                stop_req = (
                    f"TransactionID:{tx1}\r\n"
                    "Method:GetParameterNames\r\n"
                    "ParameterName:Dahua.Device.Network.Monitor.General\r\n"
                    f"channel:{channel}\r\n"
                    "state:0\r\n"
                    f"ConnectionID:{conn_id}\r\n"
                    f"stream:{stream_idx}\r\n"
                    "specifictype:0\r\n\r\n"
                ).encode("utf-8")
                self._ctrl_rpc(0xF4, stop_req)
            except Exception:
                pass
            try:
                tx2 = self._next_tx()
                del_req = (
                    f"TransactionID:{tx2}\r\n"
                    "Method:DeleteObject\r\n"
                    "ParameterName:Dahua.Device.Network.ControlConnection.Passive\r\n"
                    f"ConnectionID:{conn_id}\r\n\r\n"
                ).encode("utf-8")
                self._ctrl_rpc(0xF4, del_req)
            except Exception:
                pass
        try:
            data_sock.close()
        except OSError:
            pass
        if th.is_alive() and threading.current_thread() is not th:
            th.join(timeout=1.5)

    def close(self) -> None:
        self._keepalive_stop.set()
        for rh in list(self._real_streams.keys()):
            self.stop_realplay(rh)
        with self._ctrl_lock:
            sock = self._ctrl_sock
            sess = self._session_id
            self._ctrl_sock = None
            self._session_id = 0
            self._login_id = 0
            self._disconnected = True
        if sock is not None:
            if sess:
                try:
                    sock.sendall(_make_dvrip_hdr(0x0A, 0, b8=struct.pack("<I", sess)))
                except OSError:
                    pass
            try:
                sock.close()
            except OSError:
                pass
        self._initialized = False
