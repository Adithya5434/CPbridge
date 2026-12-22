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


class DHAVDemuxer:
    """Incremental parser for DHAV/CPAV streams, with raw Annex-B fallback."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self.codec: Optional[str] = None
        self.width: Optional[int] = None
        self.height: Optional[int] = None
        self.fps: Optional[int] = None
        self._raw_annexb_mode = False
        self._last_video_ms16: Optional[int] = None
        self._video_ts_ms: int = 1
        self._last_audio_ms16: Optional[int] = None
        self._audio_ts_ms: int = 1

    @staticmethod
    def _unwrap_ms16(ms_part: int, last_ms16: Optional[int], acc_ms: int) -> tuple[int, int]:
        if last_ms16 is None:
            return ms_part, acc_ms
        delta = (ms_part - last_ms16) & 0xFFFF
        if delta < 0x8000:
            return ms_part, acc_ms + delta
        return last_ms16, acc_ms

    def feed(self, chunk: bytes) -> Iterator[DemuxedFrame]:
        if not chunk:
            return
        self._buf.extend(chunk)

        while True:
            if len(self._buf) < 4:
                return

            # Locate DHAV or CPAV header
            idx_dhav = self._buf.find(DHAV_MAGIC)
            idx_cpav = self._buf.find(CPAV_MAGIC)
            candidates = [i for i in (idx_dhav, idx_cpav) if i >= 0]

            if not candidates:
                # Fallback: if stream starts with Annex-B start code directly
                if self._raw_annexb_mode or self._buf[:4] == b"\x00\x00\x00\x01" or self._buf[:3] == b"\x00\x00\x01":
                    self._raw_annexb_mode = True
                    data = bytes(self._buf)
                    self._buf.clear()
                    nalus = split_annexb_nalus(data)
                    if not self.codec:
                        self.codec = detect_codec_from_nalus(nalus)
                    yield DemuxedFrame(
                        media_type="video",
                        codec=self.codec,
                        is_keyframe=False,
                        payload=data,
                    )
                    return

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
                self._last_video_ms16, self._video_ts_ms = self._unwrap_ms16(
                    ms_part, self._last_video_ms16, self._video_ts_ms
                )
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
                self._last_audio_ms16, self._audio_ts_ms = self._unwrap_ms16(
                    ms_part, self._last_audio_ms16, self._audio_ts_ms
                )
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
