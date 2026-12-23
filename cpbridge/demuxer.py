"""Streaming DHAV / CPAV demuxer for CP Plus / Dahua NetSDK raw video streams.

Packet layout verified against streamparser.dll in KVMS Pro Lite:
- Header (24 bytes):
    [0:4]   magic: b"DHAV" or b"CPAV"
    [4]     frame_type:
              0xFD = I-frame (video)
              0xFC = P-frame (video)
              0xFE = B-frame (video)
              0xFB = smart I-frame (video)
              0xF0 = audio frame
              0xF1 / 0xF2 = info / metadata frame
    [5]     sub_type
    [6:8]   channel / sequence
    [8:12]  frame_seq (uint32 LE)
    [12:16] total_len (uint32 LE, includes 24-byte header + ext_len + payload + 8-byte trailer)
    [16:20] timestamp / epoch seconds (uint32 LE)
    [20:22] timestamp ms (uint16 LE)
    [22]    ext_len (uint8)
    [23]    checksum (uint8)
- Extended header (ext_len bytes, 4-byte records):
    tag == 0x80: width = rec[2] * 8, height = rec[3] * 8
    tag == 0x81: codec_id = rec[2] (2 = H264, 12/0x0C = H265/HEVC), fps = rec[3]
- Payload: [24 + ext_len : total_len - 8]
- Trailer (8 bytes): b"dhav" / b"cpav" + uint32_le(total_len)
"""

from __future__ import annotations

import struct
import time
from dataclasses import dataclass
from typing import Iterator, List, Optional, Tuple


DHAV_MAGIC = b"DHAV"
CPAV_MAGIC = b"CPAV"
VIDEO_FRAME_TYPES = {0xFD, 0xFC, 0xFE, 0xFB}
AUDIO_FRAME_TYPE = 0xF0

CODEC_MAP = {
    1: "mpeg4",
    2: "h264",
    4: "mjpeg",
    12: "hevc",  # 0x0C
}


@dataclass
class DemuxedFrame:
    media_type: str  # "video" | "audio" | "info"
    codec: Optional[str]  # "h264" | "hevc" | None
    is_keyframe: bool
    payload: bytes
    width: Optional[int] = None
    height: Optional[int] = None
    fps: Optional[int] = None
    timestamp_ms: int = 0


def split_annexb_nalus(data: bytes) -> List[bytes]:
    """Split an Annex-B byte stream into individual NAL units (without start codes)."""
    nalus: List[bytes] = []
    n = len(data)
    i = 0
    # Find first start code
    start = -1
    while i < n - 2:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                start = i + 3
                i += 3
                break
            if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                start = i + 4
                i += 4
                break
        i += 1

    if start < 0:
        return [data] if data else []

    while i < n - 2:
        if data[i] == 0 and data[i + 1] == 0:
            if data[i + 2] == 1:
                if i > start:
                    nalus.append(data[start:i])
                start = i + 3
                i += 3
                continue
            if i + 3 < n and data[i + 2] == 0 and data[i + 3] == 1:
                if i > start:
                    nalus.append(data[start:i])
                start = i + 4
                i += 4
                continue
        i += 1

    if start < n:
        nalus.append(data[start:])
    return nalus


def detect_codec_from_nalus(nalus: List[bytes]) -> Optional[str]:
    """Heuristically distinguish H.264 vs H.265 from Annex-B NAL unit headers."""
    for nalu in nalus:
        if not nalu:
            continue
        b0 = nalu[0]
        # H.265 forbidden_zero_bit=0, nal_unit_type = (b0 >> 1) & 0x3F
        # VPS=32, SPS=33, PPS=34, IDR_W_RADL=19, IDR_N_LP=20, CRA=21, TRAIL_R=1
        hevc_type = (b0 >> 1) & 0x3F
        if len(nalu) >= 2 and (b0 & 0x80) == 0 and (nalu[1] & 0x07) >= 1:
            if hevc_type in (32, 33, 34, 19, 20, 21):
                return "hevc"
        # H.264 nal_unit_type = b0 & 0x1F (SPS=7, PPS=8, IDR=5)
        h264_type = b0 & 0x1F
        if (b0 & 0x80) == 0 and h264_type in (5, 7, 8):
            return "h264"
    return None


DEFAULT_MAX_ANNEXB_BUFFER = 8 * 1024 * 1024  # 8 MiB hard cap


def _find_start_code(buf: bytes | bytearray, start: int = 0) -> Tuple[int, int]:
    """Return ``(offset, length)`` of the next Annex-B start code, or ``(-1, 0)``."""
    n = len(buf)
    i = start
    while i < n - 2:
        if buf[i] == 0 and buf[i + 1] == 0:
            if buf[i + 2] == 1:
                return i, 3
            if i + 3 < n and buf[i + 2] == 0 and buf[i + 3] == 1:
                return i, 4
        i += 1
    return -1, 0


def _strip_epb_prefix(data: bytes, max_bytes: int = 8) -> bytes:
    """Remove H.264/H.265 emulation prevention bytes (00 00 03 -> 00 00) from a short prefix."""
    out = bytearray()
    zeros = 0
    for b in data:
        if zeros >= 2 and b == 3:
            zeros = 0
            continue
        out.append(b)
        zeros = zeros + 1 if b == 0 else 0
        if len(out) >= max_bytes:
            break
    return bytes(out)


def _read_ue_bit0(data: bytes) -> Optional[int]:
    """Read an unsigned Exp-Golomb code ``ue(v)`` starting at bit 0 of ``data``."""
    if not data:
        return None
    leading_zeros = 0
    bit_pos = 0
    total_bits = len(data) * 8
    while bit_pos < total_bits:
        byte_val = data[bit_pos >> 3]
        bit = (byte_val >> (7 - (bit_pos & 7))) & 1
        bit_pos += 1
        if bit == 0:
            leading_zeros += 1
            if leading_zeros > 31:
                return None
        else:
            break
    else:
        return None
    if leading_zeros == 0:
        return 0
    if bit_pos + leading_zeros > total_bits:
        return None
    val = 0
    for _ in range(leading_zeros):
        byte_val = data[bit_pos >> 3]
        val = (val << 1) | ((byte_val >> (7 - (bit_pos & 7))) & 1)
        bit_pos += 1
    return (1 << leading_zeros) - 1 + val


def _is_first_slice_h264(nalu: bytes) -> bool:
    """Return True if an H.264 VCL slice NAL has ``first_mb_in_slice == 0``."""
    if len(nalu) < 2:
        return False
    rbsp = _strip_epb_prefix(nalu[1:10], max_bytes=6)
    first_mb = _read_ue_bit0(rbsp)
    return first_mb == 0


def _is_first_slice_hevc(nalu: bytes) -> bool:
    """Return True if an HEVC VCL slice NAL has ``first_slice_segment_in_pic_flag == 1``."""
    return len(nalu) >= 3 and (nalu[2] & 0x80) != 0


class DHAVDemuxer:
    """Incremental parser for DHAV/CPAV streams, with a persistent Annex-B AU fallback."""

    def __init__(self, max_buffer_bytes: int = DEFAULT_MAX_ANNEXB_BUFFER) -> None:
        self._buf = bytearray()
        self._max_buffer_bytes = max(65536, int(max_buffer_bytes))
        self.codec: Optional[str] = None
        self.width: Optional[int] = None
        self.height: Optional[int] = None
        self.fps: Optional[int] = None
        self._raw_annexb_mode = False
        self._pending_nalus: List[bytes] = []
        self._au_nalus: List[bytes] = []
        self._au_bytes: int = 0
        self._au_has_vcl: bool = False
        self._au_is_keyframe: bool = False
        self._last_video_ms16: Optional[int] = None
        self._last_video_wall: Optional[float] = None
        self._video_ts_ms: int = 1
        self._last_audio_ms16: Optional[int] = None
        self._last_audio_wall: Optional[float] = None
        self._audio_ts_ms: int = 1

    def _emit_au(self) -> Optional[DemuxedFrame]:
        if not self._au_nalus:
            return None
        payload = b"".join(b"\x00\x00\x00\x01" + n for n in self._au_nalus)
        is_key = self._au_is_keyframe
        self._au_nalus.clear()
        self._au_bytes = 0
        self._au_has_vcl = False
        self._au_is_keyframe = False
        return DemuxedFrame(
            media_type="video",
            codec=self.codec,
            is_keyframe=is_key,
            payload=payload,
        )

    def _append_to_au(self, nalu: bytes, *, is_vcl: bool = False, is_keyframe: bool = False) -> Optional[DemuxedFrame]:
        dropped: Optional[DemuxedFrame] = None
        if self._au_bytes + len(nalu) + 4 > self._max_buffer_bytes:
            # Hard cap: drop stale incomplete AU rather than growing memory without bound.
            self._au_nalus.clear()
            self._au_bytes = 0
            self._au_has_vcl = False
            self._au_is_keyframe = False
        self._au_nalus.append(nalu)
        self._au_bytes += len(nalu) + 4
        if is_vcl:
            self._au_has_vcl = True
        if is_keyframe:
            self._au_is_keyframe = True
        return dropped

    def _handle_annexb_nalu(self, nalu: bytes) -> Optional[DemuxedFrame]:
        if not nalu:
            return None
        if not self.codec:
            self._pending_nalus.append(nalu)
            detected = detect_codec_from_nalus(self._pending_nalus)
            if not detected:
                if sum(len(n) for n in self._pending_nalus) > self._max_buffer_bytes:
                    self._pending_nalus.clear()
                return None
            self.codec = detected
            pending = self._pending_nalus
            self._pending_nalus = []
            emitted: Optional[DemuxedFrame] = None
            for pn in pending:
                res = self._handle_annexb_nalu(pn)
                if res is not None:
                    emitted = res
            return emitted

        emitted = None
        if self.codec == "h264":
            ntype = nalu[0] & 0x1F
            is_aud = ntype == 9
            is_prefix = ntype in (6, 7, 8, 13, 15)
            is_vcl = ntype in (1, 2, 3, 4, 5)
            is_key = ntype == 5
            is_new_pic = is_vcl and _is_first_slice_h264(nalu)
        else:  # hevc
            ntype = (nalu[0] >> 1) & 0x3F
            is_aud = ntype == 35
            is_prefix = ntype in (32, 33, 34, 39)
            is_vcl = 0 <= ntype <= 31
            is_key = ntype in (16, 17, 18, 19, 20, 21)
            is_new_pic = is_vcl and _is_first_slice_hevc(nalu)

        if self._au_has_vcl and (is_aud or is_prefix or is_new_pic):
            emitted = self._emit_au()

        self._append_to_au(nalu, is_vcl=is_vcl, is_keyframe=is_key)
        return emitted

    def _feed_annexb(self) -> Iterator[DemuxedFrame]:
        """Extract only complete NAL units delimited by start codes and emit complete AUs."""
        while True:
            sc_pos, sc_len = _find_start_code(self._buf, 0)
            if sc_pos < 0:
                # Preserve last 3 bytes in case a start code straddles the next chunk.
                if len(self._buf) > 3:
                    del self._buf[:-3]
                return
            if sc_pos > 0:
                del self._buf[:sc_pos]
                sc_pos = 0

            next_pos, _ = _find_start_code(self._buf, sc_len)
            if next_pos < 0:
                # Last NAL is still incomplete; wait for more bytes unless over max buffer cap.
                if len(self._buf) > self._max_buffer_bytes:
                    self._buf.clear()
                return

            nalu = bytes(self._buf[sc_len:next_pos])
            del self._buf[:next_pos]
            if nalu:
                frame = self._handle_annexb_nalu(nalu)
                if frame is not None:
                    yield frame

    def flush(self) -> Iterator[DemuxedFrame]:
        """Emit any trailing buffered Annex-B access unit at end-of-stream."""
        if not self._raw_annexb_mode:
            return
        sc_pos, sc_len = _find_start_code(self._buf, 0)
        if sc_pos >= 0 and sc_pos + sc_len < len(self._buf):
            tail = bytes(self._buf[sc_pos + sc_len :])
            self._buf.clear()
            frame = self._handle_annexb_nalu(tail)
            if frame is not None:
                yield frame
        frame = self._emit_au()
        if frame is not None:
            yield frame

    @staticmethod
    def _unwrap_ms16(
        ms_part: int,
        last_ms16: Optional[int],
        acc_ms: int,
        elapsed_ms: Optional[float] = None,
    ) -> tuple[int, int]:
        if last_ms16 is None:
            return ms_part, acc_ms
        delta = (ms_part - last_ms16) & 0xFFFF
        if delta < 0x8000:
            return ms_part, acc_ms + delta
        back_ms = 0x10000 - delta
        # Small backward jitter (<=5s): keep clock monotonic without stalling on future frames.
        if back_ms <= 5000 and (elapsed_ms is None or elapsed_ms < 5000.0):
            return last_ms16, acc_ms
        # Long stall (>=32.7s rollover) or reconnect clock reset: re-anchor instead of freezing.
        step_ms = max(1, int(elapsed_ms)) if elapsed_ms is not None else delta
        return ms_part, acc_ms + step_ms

    def feed(self, chunk: bytes) -> Iterator[DemuxedFrame]:
        if not chunk:
            return
        self._buf.extend(chunk)

        if self._raw_annexb_mode:
            yield from self._feed_annexb()
            return

        while True:
            if len(self._buf) < 4:
                return

            # If stream starts directly with an Annex-B start code, enter raw Annex-B mode
            # before scanning for DHAV/CPAV magic (which could appear inside video payload bytes).
            if self._buf[:4] == b"\x00\x00\x00\x01" or self._buf[:3] == b"\x00\x00\x01":
                self._raw_annexb_mode = True
                yield from self._feed_annexb()
                return

            # Locate DHAV or CPAV header
            idx_dhav = self._buf.find(DHAV_MAGIC)
            idx_cpav = self._buf.find(CPAV_MAGIC)
            candidates = [i for i in (idx_dhav, idx_cpav) if i >= 0]

            if not candidates:
                # Keep last 3 bytes in case magic straddles chunk boundary
                if len(self._buf) > 3:
                    del self._buf[:-3]
                return

            idx = min(candidates)
            if idx > 0:
                del self._buf[:idx]

            if len(self._buf) < 24:
                return

            header = bytes(self._buf[:24])
            frame_type = header[4]
            total_len = struct.unpack_from("<I", header, 12)[0]
            epoch_sec = struct.unpack_from("<I", header, 16)[0]
            ms_part = struct.unpack_from("<H", header, 20)[0]
            ext_len = header[22]

            if total_len < 32 + ext_len or total_len > 16 * 1024 * 1024:
                # Invalid sync; skip 4 bytes and resync
                del self._buf[:4]
                continue

            if len(self._buf) < total_len:
                return

            packet = bytes(self._buf[:total_len])
            del self._buf[:total_len]

            # Parse extended header tags (4-byte records)
            ext_off = 24
            ext_end = 24 + ext_len
            while ext_off + 4 <= ext_end:
                tag = packet[ext_off]
                if tag == 0x80:
                    self.width = packet[ext_off + 2] * 8
                    self.height = packet[ext_off + 3] * 8
                elif tag == 0x81:
                    codec_byte = packet[ext_off + 2]
                    if codec_byte in CODEC_MAP:
                        self.codec = CODEC_MAP[codec_byte]
                    if packet[ext_off + 3] > 0:
                        self.fps = packet[ext_off + 3]
                ext_off += 4

            # Verify 8-byte trailer if present (b"dhav" / b"cpav")
            trailer_magic = packet[-8:-4]
            payload_end = total_len - 8 if trailer_magic in (b"dhav", b"cpav") else total_len
            payload = packet[24 + ext_len : payload_end]
            if not payload:
                continue

            # DHAV bytes [16:20] encode packed calendar datetime (sec rolls 59->64);
            # bytes [20:22] carry the continuous 16-bit millisecond clock (mod 65536).
            if frame_type in VIDEO_FRAME_TYPES:
                now = time.monotonic()
                elapsed_ms = (now - self._last_video_wall) * 1000.0 if self._last_video_wall is not None else None
                self._last_video_ms16, self._video_ts_ms = self._unwrap_ms16(
                    ms_part, self._last_video_ms16, self._video_ts_ms, elapsed_ms=elapsed_ms
                )
                self._last_video_wall = now
                ts_ms = self._video_ts_ms
                if not self.codec:
                    nalus = split_annexb_nalus(payload)
                    self.codec = detect_codec_from_nalus(nalus)
                yield DemuxedFrame(
                    media_type="video",
                    codec=self.codec,
                    is_keyframe=(frame_type in (0xFD, 0xFB)),
                    payload=payload,
                    width=self.width,
                    height=self.height,
                    fps=self.fps,
                    timestamp_ms=ts_ms,
                )
            elif frame_type == AUDIO_FRAME_TYPE:
                now = time.monotonic()
                elapsed_ms = (now - self._last_audio_wall) * 1000.0 if self._last_audio_wall is not None else None
                self._last_audio_ms16, self._audio_ts_ms = self._unwrap_ms16(
                    ms_part, self._last_audio_ms16, self._audio_ts_ms, elapsed_ms=elapsed_ms
                )
                self._last_audio_wall = now
                yield DemuxedFrame(
                    media_type="audio",
                    codec=None,
                    is_keyframe=False,
                    payload=payload,
                    timestamp_ms=self._audio_ts_ms,
                )
            else:
                yield DemuxedFrame(
                    media_type="info",
                    codec=self.codec,
                    is_keyframe=False,
                    payload=payload,
                    width=self.width,
                    height=self.height,
                    fps=self.fps,
                    timestamp_ms=self._video_ts_ms,
                )
