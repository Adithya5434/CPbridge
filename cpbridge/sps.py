"""Lightweight H.265 (HEVC) & H.264 SPS VUI SAR patcher.

Patches SPS NAL units in-place (before sending to decoder or RTSP clients) so
half-width / non-square CCTV streams such as 960x1080 (1080N), 704x576 (D1),
or 352x288 (CIF) advertise the target Display Aspect Ratio (default 16:9) in
their SPS VUI Extended_SAR metadata with zero transcoding overhead.
"""

from __future__ import annotations

import logging
import math
from typing import Dict, Optional, Tuple

logger = logging.getLogger(__name__)


class _BitReader:
    def __init__(self, data: bytes) -> None:
        self.data = data
        self.bitpos = 0

    def read_bit(self) -> int:
        if self.bitpos >= len(self.data) * 8:
            raise EOFError("Unexpected end of RBSP")
        b = (self.data[self.bitpos >> 3] >> (7 - (self.bitpos & 7))) & 1
        self.bitpos += 1
        return b

    def read_bits(self, n: int) -> int:
        val = 0
        for _ in range(n):
            val = (val << 1) | self.read_bit()
        return val

    def read_ue(self) -> int:
        zeros = 0
        while self.read_bit() == 0:
            zeros += 1
            if zeros > 31:
                raise ValueError("Invalid Exp-Golomb code")
        if zeros == 0:
            return 0
        return (1 << zeros) - 1 + self.read_bits(zeros)

    def read_se(self) -> int:
        u = self.read_ue()
        return (u + 1) >> 1 if (u & 1) else -(u >> 1)


def _rbsp_from_nal(nal: bytes, hdr_len: int) -> bytes:
    body = nal[hdr_len:]
    out = bytearray()
    i = 0
    n = len(body)
    while i < n:
        if i + 2 < n and body[i] == 0 and body[i + 1] == 0 and body[i + 2] == 3:
            out.append(0)
            out.append(0)
            i += 3
        else:
            out.append(body[i])
            i += 1
    return bytes(out)


def _nal_from_rbsp(nal_hdr: bytes, rbsp: bytes) -> bytes:
    out = bytearray(nal_hdr)
    zeros = 0
    for b in rbsp:
        if zeros >= 2 and b <= 3:
            out.append(3)
            zeros = 0
        out.append(b)
        if b == 0:
            zeros += 1
        else:
            zeros = 0
    return bytes(out)


def _bits_to_bytes(bits: str) -> bytes:
    # Append RBSP stop bit '1' and pad to byte boundary
    bits += "1"
    rem = len(bits) % 8
    if rem:
        bits += "0" * (8 - rem)
    return bytes(int(bits[i : i + 8], 2) for i in range(0, len(bits), 8))


def _bytes_to_bits(data: bytes) -> str:
    return "".join(f"{b:08b}" for b in data)


def _strip_rbsp_trailing(rbsp: bytes) -> str:
    bits = _bytes_to_bits(rbsp)
    idx = bits.rfind("1")
    if idx <= 0:
        return bits
    return bits[:idx]


def _compute_sar(width: int, height: int, target_dar: Tuple[int, int] = (16, 9)) -> Tuple[int, int]:
    num = target_dar[0] * height
    den = target_dar[1] * width
    g = math.gcd(num, den)
    sar_w, sar_h = num // g, den // g
    while sar_w > 65535 or sar_h > 65535:
        sar_w = max(1, sar_w >> 1)
        sar_h = max(1, sar_h >> 1)
    return sar_w, sar_h


def _skip_hevc_ptl(r: _BitReader, profile_present: bool, max_sub_layers_minus1: int) -> None:
    if profile_present:
        r.read_bits(2)  # profile_space
        r.read_bits(1)  # tier_flag
        r.read_bits(5)  # profile_idc
        r.read_bits(32)  # profile_compatibility_flag
        r.read_bits(48)  # constraint flags
    r.read_bits(8)  # general_level_idc
    sub_prof = [r.read_bit() for _ in range(max_sub_layers_minus1)]
    sub_lvl = [r.read_bit() for _ in range(max_sub_layers_minus1)]
    if max_sub_layers_minus1 > 0:
        for _ in range(8 - max_sub_layers_minus1):
            r.read_bits(2)
    for i in range(max_sub_layers_minus1):
        if sub_prof[i]:
            r.read_bits(88)
        if sub_lvl[i]:
            r.read_bits(8)


def _skip_hevc_scaling_list(r: _BitReader) -> None:
    for size_id in range(4):
        step = 3 if size_id == 3 else 1
        for _ in range(0, 6, step):
            if not r.read_bit():
                r.read_ue()
            else:
                coef_num = min(64, 1 << (4 + (size_id << 1)))
                if size_id > 1:
                    r.read_se()
                for _ in range(coef_num):
                    r.read_se()


def _skip_hevc_st_rps(r: _BitReader, num_st_rps: int) -> None:
    num_delta_pocs: list[int] = [0] * num_st_rps
    for idx in range(num_st_rps):
        inter = r.read_bit() if idx != 0 else 0
        if inter:
            # Per ITU-T H.265 §7.3.7, delta_idx_minus1 is only coded when
            # stRpsIdx == num_short_term_ref_pic_sets (in a slice header).
            # Inside the SPS loop (idx < num_st_rps), RefRpsIdx is always idx - 1.
            ref_idx = idx - 1
            r.read_bit()  # delta_rps_sign
            r.read_ue()   # abs_delta_rps_minus1
            cnt = 0
            for _ in range(num_delta_pocs[ref_idx] + 1):
                used = r.read_bit()
                use_delta = 1 if used else r.read_bit()
                if used or use_delta:
                    cnt += 1
            num_delta_pocs[idx] = cnt
        else:
            num_neg = r.read_ue()
            num_pos = r.read_ue()
            for _ in range(num_neg):
                r.read_ue()
                r.read_bit()
            for _ in range(num_pos):
                r.read_ue()
                r.read_bit()
            num_delta_pocs[idx] = num_neg + num_pos


def patch_hevc_sps_sar(sps_nal: bytes, target_dar: Tuple[int, int] = (16, 9)) -> bytes:
    """Return an HEVC SPS NAL unit with VUI Extended_SAR set for target_dar."""
    if len(sps_nal) < 4:
        return sps_nal
    rbsp = _rbsp_from_nal(sps_nal, 2)
    r = _BitReader(rbsp)

    r.read_bits(4)  # vps_id
    max_sub = r.read_bits(3)
    r.read_bit()    # temporal_id_nesting_flag
    _skip_hevc_ptl(r, True, max_sub)
    r.read_ue()     # sps_id
    chroma = r.read_ue()
    if chroma == 3:
        r.read_bit()
    width = r.read_ue()
    height = r.read_ue()
    if width <= 0 or height <= 0:
        return sps_nal

    # Subtract conformance window if present (e.g. 1088 -> 1080)
    if r.read_bit():
        cl = r.read_ue(); cr = r.read_ue(); ct = r.read_ue(); cb = r.read_ue()
        sub_wc = 2 if chroma in (1, 2) else 1
        sub_hc = 2 if chroma == 1 else 1
        width = max(2, width - sub_wc * (cl + cr))
        height = max(2, height - sub_hc * (ct + cb))

    r.read_ue()  # bit_depth_luma_minus8
    r.read_ue()  # bit_depth_chroma_minus8
    r.read_ue()  # log2_max_pic_order_cnt_lsb_minus4
    sub_ord = r.read_bit()
    start_i = 0 if sub_ord else max_sub
    for _ in range(start_i, max_sub + 1):
        r.read_ue(); r.read_ue(); r.read_ue()

    r.read_ue(); r.read_ue(); r.read_ue(); r.read_ue(); r.read_ue(); r.read_ue()
    if r.read_bit():  # scaling_list_enabled_flag
        if r.read_bit():  # sps_scaling_list_data_present_flag
            _skip_hevc_scaling_list(r)
    r.read_bit()  # amp_enabled_flag
    r.read_bit()  # sao_enabled_flag
    if r.read_bit():  # pcm_enabled_flag
        r.read_bits(8)
        r.read_ue(); r.read_ue()
        r.read_bit()
    num_st_rps = r.read_ue()
    _skip_hevc_st_rps(r, num_st_rps)
    if r.read_bit():  # long_term_ref_pics_present_flag
        n_lt = r.read_ue()
        for _ in range(n_lt):
            r.read_ue()  # lt_ref_pic_poc_lsb_sps (approx only if present; rare in live streams)
            r.read_bit()
    r.read_bit()  # sps_temporal_mvp_enabled_flag
    r.read_bit()  # strong_intra_smoothing_enabled_flag

    vui_flag_pos = r.bitpos
    vui_present = r.read_bit()

    sar_w, sar_h = _compute_sar(width, height, target_dar)
    if sar_w == sar_h:
        return sps_nal

    sar_bits = "1" + f"{255:08b}" + f"{sar_w:016b}" + f"{sar_h:016b}"
    rbsp_bits = _strip_rbsp_trailing(rbsp)

    if not vui_present:
        # Set vui_parameters_present_flag=1, insert aspect_ratio + 9 false VUI flags + keep extension_present=0
        new_bits = rbsp_bits[:vui_flag_pos] + "1" + sar_bits + "000000000" + "0"
    else:
        ar_flag_pos = r.bitpos
        ar_present = r.read_bit()
        if not ar_present:
            new_bits = rbsp_bits[:ar_flag_pos] + sar_bits + rbsp_bits[ar_flag_pos + 1 :]
        else:
            idc = r.read_bits(8)
            if idc == 255:
                r.read_bits(32)
            end_pos = r.bitpos
            new_bits = rbsp_bits[:ar_flag_pos] + sar_bits + rbsp_bits[end_pos:]

    return _nal_from_rbsp(sps_nal[:2], _bits_to_bytes(new_bits))


def patch_h264_sps_sar(sps_nal: bytes, target_dar: Tuple[int, int] = (16, 9)) -> bytes:
    """Return an H.264 SPS NAL unit with VUI Extended_SAR set for target_dar."""
    if len(sps_nal) < 5:
        return sps_nal
    rbsp = _rbsp_from_nal(sps_nal, 1)
    r = _BitReader(rbsp)

    profile_idc = r.read_bits(8)
    r.read_bits(16)  # constraint + level_idc
    r.read_ue()      # seq_parameter_set_id
    if profile_idc in (100, 110, 122, 244, 44, 83, 86, 118, 128, 138, 139, 134):
        chroma = r.read_ue()
        if chroma == 3:
            r.read_bit()
        r.read_ue(); r.read_ue()
        r.read_bit()
        if r.read_bit():
            cnt = 12 if chroma == 3 else 8
            for i in range(cnt):
                if r.read_bit():
                    sz = 16 if i < 6 else 64
                    last_scale = next_scale = 8
                    for _ in range(sz):
                        if next_scale != 0:
                            next_scale = (last_scale + r.read_se() + 256) % 256
                        last_scale = last_scale if next_scale == 0 else next_scale
    r.read_ue()  # log2_max_frame_num_minus4
    poc_type = r.read_ue()
    if poc_type == 0:
        r.read_ue()
    elif poc_type == 1:
        r.read_bit(); r.read_se(); r.read_se()
        n_ref = r.read_ue()
        for _ in range(n_ref):
            r.read_se()
    r.read_ue()  # max_num_ref_frames
    r.read_bit()  # gaps_in_frame_num_value_allowed_flag
    width = (r.read_ue() + 1) * 16
    mb_h = r.read_ue() + 1
    frame_mbs_only = r.read_bit()
    height = (2 - frame_mbs_only) * mb_h * 16
    if not frame_mbs_only:
        r.read_bit()
    r.read_bit()  # direct_8x8_inference_flag
    if r.read_bit():  # frame_cropping_flag
        cl = r.read_ue(); cr = r.read_ue(); ct = r.read_ue(); cb = r.read_ue()
        width -= (cl + cr) * 2
        height -= (ct + cb) * 2

    if width <= 0 or height <= 0:
        return sps_nal
    sar_w, sar_h = _compute_sar(width, height, target_dar)
    if sar_w == sar_h:
        return sps_nal

    vui_flag_pos = r.bitpos
    vui_present = r.read_bit()
    sar_bits = "1" + f"{255:08b}" + f"{sar_w:016b}" + f"{sar_h:016b}"
    rbsp_bits = _strip_rbsp_trailing(rbsp)

    if not vui_present:
        # vui_present=1, aspect_ratio, overscan=0, video_signal=0, chroma_loc=0, timing=0, nal_hrd=0, vcl_hrd=0, pic_struct=0, bitstream_restriction=0
        new_bits = rbsp_bits[:vui_flag_pos] + "1" + sar_bits + "00000000"
    else:
        ar_flag_pos = r.bitpos
        ar_present = r.read_bit()
        if not ar_present:
            new_bits = rbsp_bits[:ar_flag_pos] + sar_bits + rbsp_bits[ar_flag_pos + 1 :]
        else:
            idc = r.read_bits(8)
            if idc == 255:
                r.read_bits(32)
            end_pos = r.bitpos
            new_bits = rbsp_bits[:ar_flag_pos] + sar_bits + rbsp_bits[end_pos:]

    return _nal_from_rbsp(sps_nal[:1], _bits_to_bytes(new_bits))


class SPSAspectPatcher:
    """Caches patched SPS NAL units to avoid re-parsing every keyframe."""

    def __init__(self, target_dar: Optional[Tuple[int, int]] = (16, 9)) -> None:
        self.target_dar = target_dar
        self._cache: Dict[Tuple[str, bytes], bytes] = {}

    def patch_sps(self, codec: str, sps_nal: bytes) -> bytes:
        if self.target_dar is None:
            return sps_nal
        key = (codec, sps_nal)
        cached = self._cache.get(key)
        if cached is not None:
            return cached
        try:
            if codec == "hevc":
                patched = patch_hevc_sps_sar(sps_nal, self.target_dar)
            elif codec == "h264":
                patched = patch_h264_sps_sar(sps_nal, self.target_dar)
            else:
                patched = sps_nal
        except Exception as exc:
            logger.warning("Failed to patch %s SPS SAR (%s); using original SPS", codec, exc)
            patched = sps_nal
        self._cache[key] = patched
        return patched
