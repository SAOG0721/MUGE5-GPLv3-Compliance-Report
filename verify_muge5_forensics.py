#!/usr/bin/env python3
"""
Standalone, 100% static, zero-execution forensic verifier for:
    MUGE5-V0.5-Basic-838302336a.exe  (Schema v2.0)

Zero third-party Python packages required (pure Python 3.8+ standard library).
NEVER executes the target .exe or any extracted .exe/.dll binaries.

Outputs strictly verifiable technical facts (no legal conclusions in tool output):
  - Outer PE/CLR metadata, embedded resource inventory, & payload integrity
  - Exact single-commit attribution to SAOG0721/Magpie v0.6.8-experimental.1 (38416983)
  - .pdata RUNTIME_FUNCTION & .text RIP-relative `lea` cross-reference proof
    (0x5a6ed0 & 0x5a6f60 referenced 748 B apart inside the same compiled function func[9936])
  - Exact 29 SAOG0721-exclusive .cpp paths, 9 hardcoded SAOG0721 URLs, & MAGPIE.PDB
  - Engine-native tier/control flags (MUGE_OWNER_4K_TUNING / MUGE_V05_NR_TIER / MUGE_CINEMA_TOKEN)
    and ~201 KB deduplicated embedded custom HLSL (not present in SAOG0721/Magpie)
  - ECMA-335 #US metadata tokens (0x70xxxxxx), resources.pri string-start offsets,
    and high-entropy proprietary-format frontend resources (MUGE0501 + RSA public keys)

Usage:
    python verify_muge5_forensics.py <path-to-MUGE5-exe> [--redact] [--json-out report.json] [--skip-authenticode]
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import math
import platform
import re
import struct
import subprocess
import sys
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple


# ---------------------------------------------------------------------------
# Reference fingerprints (independent ground truth from SAOG0721/Magpie git)
# ---------------------------------------------------------------------------
EXPECTED_OUTER_SHA256 = "838302336a008998247ed8d92a2e3b4734b5c0e76bc4deaba88046099f6b32bc"
EXPECTED_OUTER_SIZE = 261658624
EXPECTED_ENGINE_SHA256 = "9e3ec0c6ef72854e4e1a1be330cab0fafd307e2c3df129dfc3e097dc82d1da1d"
EXPECTED_NOTICES_LF_SHA256 = "cba232a4aa8d2176f107a5a6a8ae748bbc27f38afb21a8c0b3726985166572df"
EXPECTED_GPL3_SHA256 = "3972dc9744f6499f0f9b2dbf76696f2ae7ad8af9b23dde66d6af86c9dfb36986"
EXPECTED_RSDS_GUID = "{4a86129d-263b-7767-4dd8-29f5e367c7bc}"

SOURCE_CODE_EXTENSIONS = {
    ".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx",
    ".cs", ".vb", ".fs", ".xaml", ".hlsl", ".hlsli", ".fx", ".glsl",
    ".sln", ".vcxproj", ".csproj", ".props", ".targets", ".cmake",
    ".ps1", ".py", ".sh", ".bat", ".rs", ".go", ".js", ".ts", ".java",
}

LICENSE_NOTICE_FILENAMES = {
    "AMD-FSR1-LICENSE.txt",
    "Cinema-CAS-MIT-LICENSE.txt",
    "Cinema-LICENSE.txt",
    "INTEL-XESS-LICENSE.txt",
    "INTEL-XESS-THIRD-PARTY.txt",
    "LICENSE-Magpie.txt",
    "NVIDIA-DLSS-LICENSE.txt",
    "NVIDIA-NVAPI-LICENSE.txt",
    "THIRD-PARTY-NOTICES.md",
}

# Verified against git ls-tree of upstream Blinue/Magpie v0.12.1 (69d6105d)
# vs SAOG0721/Magpie v0.6.8-experimental.1 (38416983)
SAOG0721_EXCLUSIVE_CPP_NAMES = {
    # 21 in src/Magpie.Core/
    "DLSSNRTemporal.cpp",
    "DLSSSRUpscaler.cpp",
    "FSR2Upscaler.cpp",
    "FSR2ZeroMVUpscaler.cpp",
    "FSR3Upscaler.cpp",
    "FSR3ZeroMVUpscaler.cpp",
    "FrameGuidanceD3D12Interop.cpp",
    "FrameGuidanceService.cpp",
    "HalfResOpticalFlow.cpp",
    "HdrCaptureProcessor.cpp",
    "HdrDiagnostics.cpp",
    "HdrSurfaceAdapter.cpp",
    "NgxD3D12Core.cpp",
    "ParameterInputHost.cpp",
    "PassThroughFrames.cpp",
    "RTXVideoDenoiser.cpp",
    "RTXVideoHdr.cpp",
    "ReflexController.cpp",
    "XeSSUpscaler.cpp",
    "XeSSZeroMVUpscaler.cpp",
    "ZeroFrameGuidanceProvider.cpp",
    # 3 in src/Magpie/
    "EffectCatalog.cpp",
    "ErrorService.cpp",
    "ScalingModesPage.EffectPicker.cpp",
    # 5 compiled from custom build directories
    "XeSSFGPresenter.cpp",
    "AmdOpticalFlowProvider.cpp",
    "DLSSFrameGenerator.cpp",
    "FrameTrace.cpp",
    "DLSSNRFilter.cpp",
}

ENGINE_TIER_FLAGS = [
    "MUGE_OWNER_4K_TUNING",
    "MUGE_V05_NR_TIER",
    "MUGE_CINEMA_TOKEN",
]

# Anchors for deduplicated custom embedded HLSL blocks not present in SAOG0721/Magpie
CUSTOM_HLSL_MARKERS = [
    b"\ncbuffer Phase : register(b0) {",
    b"\nTexture2D<int2> Proposed : register(t0);",
    b"\nTexture2D<float> Previous : register(t1);",
    b"\n struct Probe { int2 origin; int2 referenceSize;",
    b"\nTexture2D<float4> Color : register(t0);\nSamplerState LinearClamp : re",
]


# ---------------------------------------------------------------------------
# Pure-stdlib PE, .pdata, .text xref, & .NET CLR static parser
# ---------------------------------------------------------------------------
class SimplePE:
    def __init__(self, data: bytes):
        self.data = data
        if data[:2] != b"MZ":
            raise ValueError("Not a valid PE file (missing MZ header)")
        self.e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        if data[self.e_lfanew:self.e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("Not a valid PE file (missing PE signature)")

        coff_off = self.e_lfanew + 4
        (
            self.machine,
            self.num_sections,
            self.timestamp,
            _ptr_sym,
            _num_sym,
            self.opt_header_size,
            self.characteristics,
        ) = struct.unpack_from("<HHIIIHH", data, coff_off)

        opt_off = coff_off + 20
        self.opt_magic = struct.unpack_from("<H", data, opt_off)[0]
        self.is_pe32_plus = self.opt_magic == 0x20B
        dd_off = opt_off + (112 if self.is_pe32_plus else 96)
        self.data_dirs: List[Tuple[int, int]] = []
        for i in range(16):
            rva, sz = struct.unpack_from("<II", data, dd_off + i * 8)
            self.data_dirs.append((rva, sz))

        sec_off = opt_off + self.opt_header_size
        self.sections: List[Dict[str, Any]] = []
        for i in range(self.num_sections):
            off = sec_off + i * 40
            name = data[off:off + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, vrva, rsize, rptr = struct.unpack_from("<IIII", data, off + 8)
            self.sections.append({
                "name": name,
                "vsize": vsize,
                "vrva": vrva,
                "rsize": rsize,
                "rptr": rptr,
            })

    def rva_to_offset(self, rva: int) -> Optional[int]:
        for s in self.sections:
            span = max(s["vsize"], s["rsize"])
            if s["vrva"] <= rva < s["vrva"] + span:
                off = s["rptr"] + (rva - s["vrva"])
                if off < len(self.data):
                    return off
        return None

    def offset_to_rva(self, file_off: int) -> Optional[int]:
        for s in self.sections:
            if s["rptr"] <= file_off < s["rptr"] + s["rsize"]:
                return s["vrva"] + (file_off - s["rptr"])
        return None

    def find_pdata_function(self, target_rva: int) -> Optional[Dict[str, Any]]:
        """Binary search .pdata RUNTIME_FUNCTION table (12 bytes per entry)."""
        pdata_rva, pdata_sz = self.data_dirs[3]
        if not pdata_rva or pdata_sz < 12:
            return None
        pdata_off = self.rva_to_offset(pdata_rva)
        if pdata_off is None:
            return None
        n_funcs = pdata_sz // 12
        lo, hi = 0, n_funcs - 1
        while lo <= hi:
            mid = (lo + hi) // 2
            begin_rva, end_rva, unwind_rva = struct.unpack_from("<III", self.data, pdata_off + mid * 12)
            if target_rva < begin_rva:
                hi = mid - 1
            elif target_rva >= end_rva:
                lo = mid + 1
            else:
                return {
                    "func_index": mid,
                    "begin_rva": hex(begin_rva),
                    "end_rva": hex(end_rva),
                    "size_bytes": end_rva - begin_rva,
                    "unwind_rva": hex(unwind_rva),
                }
        return None

    def find_text_rip_lea_xrefs(self, target_rvas: List[int]) -> Dict[int, List[int]]:
        """Scan .text for x64 RIP-relative LEA instructions (48/4C 8D modrm disp32)."""
        text_sec = next((s for s in self.sections if s["name"] == ".text"), None)
        if text_sec is None:
            return {r: [] for r in target_rvas}
        txt_vrva = text_sec["vrva"]
        txt = self.data[text_sec["rptr"]:text_sec["rptr"] + text_sec["rsize"]]
        target_set = set(target_rvas)
        hits: Dict[int, List[int]] = {r: [] for r in target_rvas}
        n = len(txt) - 7
        i = 0
        while i < n:
            b0 = txt[i]
            if (b0 == 0x48 or b0 == 0x4C) and txt[i + 1] == 0x8D and (txt[i + 2] & 0xC7) == 0x05:
                disp = struct.unpack_from("<i", txt, i + 3)[0]
                instr_rva = txt_vrva + i
                resolved = instr_rva + 7 + disp
                if resolved in target_set:
                    hits[resolved].append(instr_rva)
            i += 1
        return hits

    def parse_rsds_pdb(self) -> Optional[Dict[str, Any]]:
        dbg_rva, dbg_sz = self.data_dirs[6]
        if not dbg_rva or not dbg_sz:
            return None
        dbg_off = self.rva_to_offset(dbg_rva)
        if dbg_off is None:
            return None
        count = dbg_sz // 28
        for i in range(count):
            entry_off = dbg_off + i * 28
            _ch, _ts, _maj, _min, dtype, size_of_data, _addr, ptr_raw = struct.unpack_from(
                "<IIHHIIII", self.data, entry_off
            )
            if dtype == 2 and ptr_raw and size_of_data >= 24:
                blob = self.data[ptr_raw:ptr_raw + size_of_data]
                if blob[:4] == b"RSDS":
                    # Microsoft GUID struct: Data1 (u32 LE), Data2 (u16 LE), Data3 (u16 LE), Data4 (8B BE)
                    g1, g2, g3 = struct.unpack_from("<IHH", blob, 4)
                    g4 = blob[12:20]
                    guid_std = f"{{{g1:08x}-{g2:04x}-{g3:04x}-{g4[:2].hex()}-{g4[2:].hex()}}}"
                    age = struct.unpack_from("<I", blob, 20)[0]
                    pdb_path = blob[24:].split(b"\x00", 1)[0].decode("utf-8", "replace")
                    return {
                        "offset": hex(ptr_raw),
                        "guid": guid_std,
                        "age": age,
                        "pdb_path": pdb_path,
                    }
        return None

    def parse_version_info(self) -> Dict[str, str]:
        """Static parser for PE VS_VERSION_INFO StringFileInfo key/value pairs."""
        res_rva, res_sz = self.data_dirs[2]
        if not res_rva or not res_sz:
            return {}
        res_off = self.rva_to_offset(res_rva)
        if res_off is None:
            return {}
        rsrc_blob = self.data[res_off:res_off + res_sz]
        sig = "VS_VERSION_INFO".encode("utf-16le")
        idx = rsrc_blob.find(sig)
        if idx == -1:
            return {}

        result: Dict[str, str] = {}
        sfi_marker = "StringFileInfo".encode("utf-16le")
        sfi_pos = rsrc_blob.find(sfi_marker, idx)
        if sfi_pos == -1:
            return result

        sfi_hdr = sfi_pos - 6
        sfi_len = struct.unpack_from("<H", rsrc_blob, sfi_hdr)[0]
        sfi_end = min(len(rsrc_blob), sfi_hdr + sfi_len)

        pos = sfi_pos + len(sfi_marker) + 2
        pos = (pos + 3) & ~3
        while pos + 6 < sfi_end:
            st_len, _st_val_len, _st_type = struct.unpack_from("<HHH", rsrc_blob, pos)
            if st_len < 6:
                break
            st_end = min(sfi_end, pos + st_len)
            k_end = pos + 6
            while k_end + 1 < st_end and rsrc_blob[k_end:k_end + 2] != b"\x00\x00":
                k_end += 2
            child = (k_end + 2 + 3) & ~3
            while child + 6 < st_end:
                c_len, c_vlen, c_type = struct.unpack_from("<HHH", rsrc_blob, child)
                if c_len < 6:
                    break
                c_end = min(st_end, child + c_len)
                ck_end = child + 6
                while ck_end + 1 < c_end and rsrc_blob[ck_end:ck_end + 2] != b"\x00\x00":
                    ck_end += 2
                key = rsrc_blob[child + 6:ck_end].decode("utf-16le", "replace")
                val_pos = (ck_end + 2 + 3) & ~3
                if c_type == 1 and c_vlen > 0 and val_pos < c_end:
                    val_bytes = rsrc_blob[val_pos:min(c_end, val_pos + c_vlen * 2)]
                    val = val_bytes.decode("utf-16le", "replace").rstrip("\x00")
                else:
                    val = ""
                if key:
                    result[key] = val
                child = (c_end + 3) & ~3
            pos = (st_end + 3) & ~3
        return result


def read_compressed_uint(buf: bytes, pos: int) -> Tuple[int, int]:
    b0 = buf[pos]
    if (b0 & 0x80) == 0:
        return b0, pos + 1
    if (b0 & 0xC0) == 0x80:
        return ((b0 & 0x3F) << 8) | buf[pos + 1], pos + 2
    val = ((b0 & 0x1F) << 24) | (buf[pos + 1] << 16) | (buf[pos + 2] << 8) | buf[pos + 3]
    return val, pos + 4


def parse_dotnet_metadata(pe: SimplePE) -> Dict[str, Any]:
    """Pure-stdlib ECMA-335 CLR parser for #US strings (with Tokens) and ManifestResources."""
    clr_rva, clr_sz = pe.data_dirs[14]
    if not clr_rva or clr_sz < 72:
        raise ValueError("Target PE does not contain a .NET CLR header")
    clr_off = pe.rva_to_offset(clr_rva)
    if clr_off is None:
        raise ValueError("Cannot map CLR header RVA")

    meta_rva, meta_sz = struct.unpack_from("<II", pe.data, clr_off + 8)
    res_rva, res_sz = struct.unpack_from("<II", pe.data, clr_off + 24)
    meta_off = pe.rva_to_offset(meta_rva)
    res_off = pe.rva_to_offset(res_rva) if res_rva else None
    if meta_off is None:
        raise ValueError("Cannot map CLR metadata root RVA")

    md = pe.data[meta_off:meta_off + meta_sz]
    if md[:4] != b"BSJB":
        raise ValueError("Invalid CLR metadata root signature")
    ver_len = struct.unpack_from("<I", md, 12)[0]
    runtime_version = md[16:16 + ver_len].rstrip(b"\x00").decode("ascii", "replace")
    pos = 16 + ver_len + 2
    num_streams = struct.unpack_from("<H", md, pos)[0]
    pos += 2

    streams: Dict[str, bytes] = {}
    for _ in range(num_streams):
        s_off, s_sz = struct.unpack_from("<II", md, pos)
        pos += 8
        name_end = md.index(b"\x00", pos)
        s_name = md[pos:name_end].decode("ascii", "replace")
        pos = (name_end + 1 + 3) & ~3
        streams[s_name] = md[s_off:s_off + s_sz]

    # 1) Parse #US (User Strings) heap with ECMA-335 metadata tokens (0x70000000 | heap_offset)
    us_entries: List[Dict[str, Any]] = []
    if "#US" in streams:
        us = streams["#US"]
        p = 1
        idx = 0
        while p < len(us):
            heap_offset = p
            slen, p = read_compressed_uint(us, p)
            if slen == 0:
                continue
            raw = us[p:p + slen]
            p += slen
            payload = raw[:-1] if len(raw) >= 1 else b""
            if len(payload) % 2 == 1:
                payload = payload[:-1]
            text = payload.decode("utf-16le", "replace")
            us_entries.append({
                "index": idx,
                "token": f"0x{0x70000000 | heap_offset:08x}",
                "text": text,
            })
            idx += 1

    # 2) Parse #~ tables to locate ManifestResource (table 0x28 = 40)
    manifest_resources: List[Dict[str, Any]] = []
    if "#~" in streams and "#Strings" in streams:
        t = streams["#~"]
        strings_heap = streams["#Strings"]
        heap_sizes = t[6]
        str_idx_sz = 4 if (heap_sizes & 0x01) else 2
        guid_idx_sz = 4 if (heap_sizes & 0x02) else 2
        blob_idx_sz = 4 if (heap_sizes & 0x04) else 2
        valid_mask, _sorted_mask = struct.unpack_from("<QQ", t, 8)
        tp = 24
        row_counts: Dict[int, int] = {}
        for tid in range(64):
            if (valid_mask >> tid) & 1:
                row_counts[tid] = struct.unpack_from("<I", t, tp)[0]
                tp += 4

        def idx_sz(tid: int) -> int:
            return 4 if row_counts.get(tid, 0) >= 65536 else 2

        def coded_sz(tables: List[int], tag_bits: int) -> int:
            mx = max((row_counts.get(x, 0) for x in tables), default=0)
            return 4 if mx >= (1 << (16 - tag_bits)) else 2

        row_sizes: Dict[int, int] = {
            0x00: 2 + str_idx_sz + guid_idx_sz * 3,
            0x01: coded_sz([0x00, 0x1A, 0x23, 0x01], 2) + str_idx_sz * 2,
            0x02: 4 + str_idx_sz * 2 + coded_sz([0x02, 0x01, 0x1B], 2) + idx_sz(0x04) + idx_sz(0x06),
            0x04: 2 + str_idx_sz + blob_idx_sz,
            0x06: 4 + 2 + 2 + str_idx_sz + blob_idx_sz + idx_sz(0x08),
            0x08: 2 + 2 + str_idx_sz,
            0x09: idx_sz(0x02) + coded_sz([0x02, 0x01, 0x1B], 2),
            0x0A: coded_sz([0x02, 0x01, 0x1A, 0x06, 0x1B], 3) + str_idx_sz + blob_idx_sz,
            0x0B: 2 + coded_sz([0x04, 0x08, 0x17], 2) + blob_idx_sz,
            0x0C: coded_sz([0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B, 0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B], 5)
                  + coded_sz([0x06, 0x0A], 3) + blob_idx_sz,
            0x0D: coded_sz([0x04, 0x08], 1) + blob_idx_sz,
            0x0E: 2 + coded_sz([0x02, 0x06, 0x20], 2) + blob_idx_sz,
            0x0F: 2 + 4 + idx_sz(0x02),
            0x10: 4 + idx_sz(0x04),
            0x11: blob_idx_sz,
            0x12: idx_sz(0x02) + idx_sz(0x14),
            0x14: 2 + str_idx_sz + coded_sz([0x02, 0x01, 0x1B], 2),
            0x15: idx_sz(0x02) + idx_sz(0x17),
            0x17: 2 + str_idx_sz + blob_idx_sz,
            0x18: 2 + idx_sz(0x06) + coded_sz([0x14, 0x17], 1),
            0x19: idx_sz(0x02) + coded_sz([0x06, 0x0A], 1) * 2,
            0x1A: str_idx_sz,
            0x1B: blob_idx_sz,
            0x1C: 2 + coded_sz([0x04, 0x06], 1) + str_idx_sz + idx_sz(0x1A),
            0x1D: 4 + idx_sz(0x04),
            0x20: 4 + 2 * 4 + 4 + blob_idx_sz + str_idx_sz * 2,
            0x21: 4,
            0x22: 12,
            0x23: 2 * 4 + 4 + blob_idx_sz + str_idx_sz * 2 + blob_idx_sz,
            0x24: 4 + idx_sz(0x23),
            0x25: 12 + idx_sz(0x23),
            0x26: 4 + str_idx_sz + blob_idx_sz,
            0x27: 4 + 4 + str_idx_sz * 2 + coded_sz([0x26, 0x23, 0x27], 2),
            0x28: 4 + 4 + str_idx_sz + coded_sz([0x26, 0x23, 0x27], 2),
        }

        def read_str(idx: int) -> str:
            end = strings_heap.find(b"\x00", idx)
            if end == -1:
                end = len(strings_heap)
            return strings_heap[idx:end].decode("utf-8", "replace")

        for tid in range(0x29):
            cnt = row_counts.get(tid, 0)
            if cnt == 0:
                continue
            rsz = row_sizes.get(tid)
            if rsz is None:
                raise ValueError(f"Unexpected CLR table 0x{tid:02x} before ManifestResource")
            if tid == 0x28:
                impl_sz = coded_sz([0x26, 0x23, 0x27], 2)
                for i in range(cnt):
                    r_offset, r_flags = struct.unpack_from("<II", t, tp)
                    name_idx = struct.unpack_from("<I" if str_idx_sz == 4 else "<H", t, tp + 8)[0]
                    impl = struct.unpack_from("<I" if impl_sz == 4 else "<H", t, tp + 8 + str_idx_sz)[0]
                    r_name = read_str(name_idx)
                    entry: Dict[str, Any] = {
                        "index": i + 1,
                        "name": r_name,
                        "offset": r_offset,
                        "flags": r_flags,
                        "implementation": impl,
                    }
                    if impl == 0 and res_off is not None and r_offset + 4 <= res_sz:
                        abs_off = res_off + r_offset
                        blob_len = struct.unpack_from("<I", pe.data, abs_off)[0]
                        entry["file_offset"] = abs_off + 4
                        entry["size"] = blob_len
                    manifest_resources.append(entry)
                    tp += rsz
            else:
                tp += cnt * rsz

    return {
        "runtime_version": runtime_version,
        "user_strings": us_entries,
        "manifest_resources": manifest_resources,
    }


# ---------------------------------------------------------------------------
# Generic regex redaction (ZERO personal handles/usernames hardcoded in code)
# ---------------------------------------------------------------------------
WECHAT_HANDLE_RE = re.compile(r"\bmu[a-z]{2,8}\d{3,}\b", re.IGNORECASE)
WINDOWS_SAMPLE_PATH_RE = re.compile(r"(?i)[A-Za-z]:\\Users\\[^\\/\s\"']+\\[^\s\"']*\.exe")
WINDOWS_USER_DIR_RE = re.compile(r"(?i)([A-Za-z]:\\Users\\)[^\\/\s\"']+(?=[\\/]|$)")
DOUYIN_SEC_UID_RE = re.compile(r"(MS4wLjABAAAA)[A-Za-z0-9_-]{12,}([A-Za-z0-9_-]{4})")


def redact_text(s: str, enabled: bool) -> str:
    if not enabled:
        return s
    # 1) Mask full local sample file paths (e.g. in Authenticode StatusMessage)
    s = WINDOWS_SAMPLE_PATH_RE.sub("<LOCAL_SAMPLE_PATH>", s)
    # 2) Mask any remaining Windows local profile usernames
    s = WINDOWS_USER_DIR_RE.sub(r"\1<REDACTED>", s)
    # 3) Tightly mask private messenger handles to first 2 chars + *******
    s = WECHAT_HANDLE_RE.sub("mu*******", s)
    # 4) Mask Douyin sec_uid middle segment
    s = DOUYIN_SEC_UID_RE.sub(r"\1***REDACTED***\2", s)
    return s


def redact_obj(obj: Any, enabled: bool) -> Any:
    if not enabled:
        return obj
    if isinstance(obj, str):
        return redact_text(obj, True)
    if isinstance(obj, list):
        return [redact_obj(x, True) for x in obj]
    if isinstance(obj, dict):
        return {k: redact_obj(v, True) for k, v in obj.items()}
    return obj


def shannon_entropy(data: bytes) -> float:
    if not data:
        return 0.0
    counts = Counter(data)
    n = len(data)
    return round(-sum((c / n) * math.log2(c / n) for c in counts.values()), 4)


def verify_authenticode_path_readonly(target_path: Path) -> Dict[str, Any]:
    if platform.system() != "Windows":
        return {
            "checked": False,
            "status": "SkippedNonWindows",
            "detail": "Windows Get-AuthenticodeSignature is only available on Windows hosts.",
        }
    escaped = str(target_path).replace("'", "''")
    ps_cmd = (
        f"$sig = Get-AuthenticodeSignature -LiteralPath '{escaped}'; "
        "$obj = [ordered]@{"
        "Status = $sig.Status.ToString(); "
        "StatusMessage = $sig.StatusMessage; "
        "SignerSubject = if ($sig.SignerCertificate) { $sig.SignerCertificate.Subject } else { $null }"
        "}; "
        "$obj | ConvertTo-Json -Compress"
    )
    proc = subprocess.run(
        ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_cmd],
        capture_output=True,
        text=True,
        timeout=60,
    )
    if proc.returncode != 0 or not proc.stdout.strip():
        return {
            "checked": False,
            "status": "PowerShellError",
            "stderr": proc.stderr.strip(),
        }
    data = json.loads(proc.stdout.strip())
    data["checked"] = True
    return data


def sha256_bytes(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


# ---------------------------------------------------------------------------
# Main forensic verification pipeline
# ---------------------------------------------------------------------------
def run_verification(target_path: Path, redact: bool = False, skip_authenticode: bool = False) -> Dict[str, Any]:
    if not target_path.is_file():
        raise FileNotFoundError(f"Target file not found: {target_path}")

    outer_bytes = target_path.read_bytes()
    outer_sha256 = sha256_bytes(outer_bytes)
    outer_size = len(outer_bytes)
    outer_pe = SimplePE(outer_bytes)
    outer_ver = outer_pe.parse_version_info()
    outer_ts_utc = datetime.fromtimestamp(outer_pe.timestamp, tz=timezone.utc).isoformat()
    outer_sig = (
        {"checked": False, "status": "SkippedByFlag"}
        if skip_authenticode
        else verify_authenticode_path_readonly(target_path)
    )

    clr = parse_dotnet_metadata(outer_pe)
    us_entries: List[Dict[str, Any]] = clr["user_strings"]
    empty_us_indices = [e["index"] for e in us_entries if e["text"] == ""]
    resources: List[Dict[str, Any]] = clr["manifest_resources"]

    # High-entropy MUGE0501 proprietary-format frontend resources & RSA public keys
    muge0501_blobs: List[Dict[str, Any]] = []
    rsa_public_keys: List[Dict[str, Any]] = []
    for r in resources:
        if "file_offset" not in r:
            continue
        blob = outer_bytes[r["file_offset"]:r["file_offset"] + r["size"]]
        if blob[:8] == b"MUGE0501":
            muge0501_blobs.append({
                "name": r["name"],
                "size_bytes": r["size"],
                "header_magic": "MUGE0501",
                "shannon_entropy_bits_per_byte": shannon_entropy(blob[8:]),
                "sha256": sha256_bytes(blob),
            })
        elif blob[:12] == b"<RSAKeyValue":
            rsa_public_keys.append({
                "name": r["name"],
                "size_bytes": r["size"],
                "sha256": sha256_bytes(blob),
            })

    # Locate muge.payload
    payload_entry = next((r for r in resources if r["name"] == "muge.payload"), None)
    if payload_entry is None or "file_offset" not in payload_entry:
        raise RuntimeError("Embedded CLR resource 'muge.payload' not found")
    payload_bytes = outer_bytes[
        payload_entry["file_offset"]:payload_entry["file_offset"] + payload_entry["size"]
    ]
    payload_sha256 = sha256_bytes(payload_bytes)

    # Parse muge.payload ZIP entirely in memory
    payload_files: List[Dict[str, Any]] = []
    source_code_files: List[str] = []
    license_notice_files: List[str] = []
    blob_cache: Dict[str, bytes] = {}
    needed_in_memory = {
        "Muge.Engine.exe",
        "THIRD-PARTY-NOTICES.md",
        "LICENSE-Magpie.txt",
        "resources.pri",
        "payload-hashes.json",
    }

    with zipfile.ZipFile(io.BytesIO(payload_bytes), "r") as zf:
        for info in zf.infolist():
            if info.is_dir():
                continue
            rel = info.filename.replace("\\", "/")
            data = zf.read(info.filename)
            h = sha256_bytes(data)
            ext = Path(rel).suffix.lower()
            if ext in SOURCE_CODE_EXTENSIONS:
                source_code_files.append(rel)
            if rel in LICENSE_NOTICE_FILENAMES:
                license_notice_files.append(rel)
            payload_files.append({
                "path": rel,
                "size": len(data),
                "sha256": h,
            })
            if rel in needed_in_memory:
                blob_cache[rel] = data

    # Verify payload-hashes.json internal consistency
    payload_hashes_checked = 0
    payload_hashes_mismatches = 0
    if "payload-hashes.json" in blob_cache:
        ph_obj = json.loads(blob_cache["payload-hashes.json"].decode("utf-8-sig"))
        file_map = {f["path"].lower(): f["sha256"].lower() for f in payload_files}
        entries = ph_obj.get("files", ph_obj) if isinstance(ph_obj, dict) else ph_obj
        if isinstance(entries, dict):
            items = entries.items()
        elif isinstance(entries, list):
            items = [(x.get("path") or x.get("file"), x.get("sha256") or x.get("hash")) for x in entries]
        else:
            items = []
        for k, v in items:
            if not k or not v:
                continue
            payload_hashes_checked += 1
            norm_k = str(k).replace("\\", "/").lower()
            if file_map.get(norm_k) != str(v).lower():
                payload_hashes_mismatches += 1

    # THIRD-PARTY-NOTICES.md (v0.6.8-experimental(.1) attribution anchor) & LICENSE-Magpie.txt
    notices_raw = blob_cache.get("THIRD-PARTY-NOTICES.md", b"")
    notices_lf = notices_raw.replace(b"\r\n", b"\n")
    notices_lf_sha256 = sha256_bytes(notices_lf)
    gpl_raw = blob_cache.get("LICENSE-Magpie.txt", b"")
    gpl_sha256 = sha256_bytes(gpl_raw)

    # Muge.Engine.exe static analysis
    eng_bytes = blob_cache["Muge.Engine.exe"]
    eng_sha256 = sha256_bytes(eng_bytes)
    eng_pe = SimplePE(eng_bytes)
    eng_ver = eng_pe.parse_version_info()
    eng_pdb = eng_pe.parse_rsds_pdb()

    # Single-commit 38416983 anchor + .text RIP-relative `lea` xref + .pdata func[9936] proof
    s1_needle = b"XeSSFG SDK output: requested={}x frames={} submissions={} partialBursts={} lastFrames={} lastFGResult={} motionFrames={} (not display events)"
    s1_off = eng_bytes.find(s1_needle)
    s1_end = eng_bytes.index(b"\x00", s1_off) if s1_off != -1 else -1
    s1_rva = eng_pe.offset_to_rva(s1_off) if s1_off != -1 else None

    s2_needle = b"D4 2x pacing: "
    s2_off = eng_bytes.find(s2_needle)
    s2_end = eng_bytes.index(b"\x00", s2_off) if s2_off != -1 else -1
    s2_text = eng_bytes[s2_off:s2_end].decode("utf-8", "replace") if s2_off != -1 else ""
    s2_rva = eng_pe.offset_to_rva(s2_off) if s2_off != -1 else None
    gap_bytes = eng_bytes[s1_end:s2_off] if (s1_end != -1 and s2_off != -1 and s2_off >= s1_end) else b""

    xref_map = eng_pe.find_text_rip_lea_xrefs([r for r in (s1_rva, s2_rva) if r is not None])
    s1_xrefs = xref_map.get(s1_rva, []) if s1_rva is not None else []
    s2_xrefs = xref_map.get(s2_rva, []) if s2_rva is not None else []
    s1_func = eng_pe.find_pdata_function(s1_xrefs[0]) if s1_xrefs else None
    s2_func = eng_pe.find_pdata_function(s2_xrefs[0]) if s2_xrefs else None
    same_compiled_function = bool(
        s1_func and s2_func and s1_func["func_index"] == s2_func["func_index"]
    )
    xref_distance = abs(s1_xrefs[0] - s2_xrefs[0]) if (s1_xrefs and s2_xrefs) else None

    old_v068_0_str = b"XeSSFG 3x/4x currently supports None or AMD optical flow"
    old_v068_0_present = old_v068_0_str in eng_bytes

    # 29 SAOG0721-exclusive .cpp paths
    all_cpp_paths = sorted(set(
        m.decode("utf-8", "replace")
        for m in re.findall(rb"[A-Za-z]:\\[^\x00\r\n\"]+?\.cpp", eng_bytes)
    ))
    saog_exclusive_cpps = []
    saog_core_cpps = []
    for p in all_cpp_paths:
        fname = p.split("\\")[-1]
        if fname in SAOG0721_EXCLUSIVE_CPP_NAMES:
            saog_exclusive_cpps.append({"filename": fname, "leaked_build_path": p})
            if "\\Magpie.Core\\" in p:
                saog_core_cpps.append(fname)

    # 9 hardcoded UTF-16LE SAOG0721/Magpie URLs in Muge.Engine.exe
    u16_prefix = "https://github.com/SAOG0721/Magpie".encode("utf-16le")
    saog_urls: List[Dict[str, str]] = []
    pos = 0
    while True:
        idx = eng_bytes.find(u16_prefix, pos)
        if idx == -1:
            break
        end = idx
        while end + 1 < len(eng_bytes) and eng_bytes[end:end + 2] != b"\x00\x00":
            end += 2
        saog_urls.append({
            "offset": hex(idx),
            "url": eng_bytes[idx:end].decode("utf-16le", "replace"),
        })
        pos = end + 2

    # Engine-native tier/control flags
    engine_tier_flags_found: List[Dict[str, Any]] = []
    for flag in ENGINE_TIER_FLAGS:
        off = eng_bytes.find(flag.encode("ascii"))
        if off != -1:
            engine_tier_flags_found.append({
                "flag": flag,
                "encoding": "ascii",
                "file_offset": hex(off),
                "rva": hex(eng_pe.offset_to_rva(off)) if eng_pe.offset_to_rva(off) is not None else None,
            })

    # Deduplicated custom embedded HLSL blocks not in SAOG0721/Magpie
    seen_hlsl_hashes = set()
    seen_hlsl_shapes = set()
    custom_hlsl_blocks: List[Dict[str, Any]] = []
    unique_hlsl_bytes = 0
    unique_hlsl_lines = 0
    for marker in CUSTOM_HLSL_MARKERS:
        pos = 0
        while True:
            idx = eng_bytes.find(marker, pos)
            if idx == -1:
                break
            end = eng_bytes.index(b"\x00", idx)
            chunk = eng_bytes[idx:end]
            h = sha256_bytes(chunk)
            if h not in seen_hlsl_hashes:
                seen_hlsl_hashes.add(h)
                lines = chunk.count(b"\n") + 1
                shape = (len(chunk), lines)
                is_primary_unique = shape not in seen_hlsl_shapes
                if is_primary_unique:
                    seen_hlsl_shapes.add(shape)
                    unique_hlsl_bytes += len(chunk)
                    unique_hlsl_lines += lines
                custom_hlsl_blocks.append({
                    "file_offset": hex(idx),
                    "size_bytes": len(chunk),
                    "line_count": lines,
                    "primary_unique": is_primary_unique,
                    "sha256": h,
                })
            pos = end + 1
    custom_hlsl_total_bytes = sum(b["size_bytes"] for b in custom_hlsl_blocks)
    custom_hlsl_total_lines = sum(b["line_count"] for b in custom_hlsl_blocks)

    # .NET #US heap analysis (using ECMA-335 Tokens + generic pattern matching)
    url_re = re.compile(r"https?://[^\s\"'<>]+", re.IGNORECASE)
    dotnet_urls = sorted(set(
        m.group(0)
        for e in us_entries
        for m in url_re.finditer(e["text"])
    ))
    repo_url_re = re.compile(r"https?://(github\.com|gitee\.com|gitlab\.com|gitcode\.com|codeberg\.org)/", re.IGNORECASE)
    dotnet_modified_source_repo_urls = [u for u in dotnet_urls if repo_url_re.search(u)]

    gpl_source_claims = [
        {"token": e["token"], "index": e["index"], "text": e["text"]}
        for e in us_entries
        if ("GPL-3.0" in e["text"] and ("源码" in e["text"] or "许可证" in e["text"]))
    ]
    gating_and_membership_strings = [
        {"token": e["token"], "index": e["index"], "text": e["text"]}
        for e in us_entries
        if (
            any(k in e["text"] for k in [
                "基础版仅支持", "基础版已锁定", "开通会员", "添加木哥微信",
                "兑换激活码", "授权已到期", "签名校验失败", "完整性校验未通过", "*.mumu",
            ])
            or WECHAT_HANDLE_RE.search(e["text"])
        )
    ]

    # resources.pri string-start offsets (both UTF-8 and UTF-16LE unified to string start)
    pri_bytes = blob_cache["resources.pri"]
    pri_traces: List[Dict[str, Any]] = []
    for label, needle in [
        ("reskin_blunder_extract_en", "C:\\Magpie\\"),
        ("reskin_blunder_smooth_motion_en", "Smooth Motion is configured for Magpie"),
        ("reskin_blunder_uiaccess_en", "UIAccess privilege to support touch input"),
    ]:
        nb = needle.encode("utf-8")
        idx = pri_bytes.find(nb)
        if idx != -1:
            start = pri_bytes.rfind(b"\x00", 0, idx) + 1
            end = pri_bytes.find(b"\x00", idx)
            pri_traces.append({
                "tag": label,
                "offset": hex(start),
                "substring_offset": hex(idx),
                "encoding": "utf-8",
                "text": pri_bytes[start:end].decode("utf-8", "replace"),
            })

    for label, needle in [
        ("reskin_blunder_extract_zh", "C:\\Magpie\\"),
        ("pri_saog0721_attribution", "基于 Magpie / SAOG0721 实验分支 · GPLv3"),
        ("pri_saog0721_repo_url", "https://github.com/SAOG0721/Magpie"),
        ("pri_saog0721_license_url", "https://github.com/SAOG0721/Magpie/blob/experimental/LICENSE"),
    ]:
        nb16 = needle.encode("utf-16le")
        idx = pri_bytes.find(nb16)
        if idx != -1:
            start = idx
            while start >= 2 and pri_bytes[start - 2:start] != b"\x00\x00":
                start -= 2
            end = idx + len(nb16)
            while end + 1 < len(pri_bytes) and pri_bytes[end:end + 2] != b"\x00\x00":
                end += 2
            raw_u16 = pri_bytes[start:end]
            # Skip any leading 2-byte PRI length prefix control code unit (< 0x20)
            while len(raw_u16) >= 2 and struct.unpack_from("<H", raw_u16, 0)[0] < 0x20:
                raw_u16 = raw_u16[2:]
                start += 2
            text = raw_u16.decode("utf-16le", "replace")
            pri_traces.append({
                "tag": label,
                "offset": hex(start),
                "substring_offset": hex(idx),
                "encoding": "utf-16le",
                "text": text,
            })

    # -----------------------------------------------------------------------
    # Deterministic pure-fact assertions (28 assertions)
    # -----------------------------------------------------------------------
    assertions: Dict[str, bool] = {
        "outer_sha256_matches": outer_sha256 == EXPECTED_OUTER_SHA256,
        "outer_size_matches": outer_size == EXPECTED_OUTER_SIZE,
        "clr_resources_count_203": len(resources) == 203,
        "us_heap_count_2160_empty_at_index_11": (len(us_entries) == 2160 and empty_us_indices == [11]),
        "payload_files_count_81": len(payload_files) == 81,
        "payload_license_notice_files_count_9": len(license_notice_files) == 9,
        "payload_source_code_files_zero": len(source_code_files) == 0,
        "dotnet_modified_source_repo_urls_zero": len(dotnet_modified_source_repo_urls) == 0,
        "gpl3_license_present_and_exact": gpl_sha256 == EXPECTED_GPL3_SHA256,
        "third_party_notices_lf_sha256_matches_v068_exp1": notices_lf_sha256 == EXPECTED_NOTICES_LF_SHA256,
        "engine_sha256_matches": eng_sha256 == EXPECTED_ENGINE_SHA256,
        "engine_version_original_filename_magpie": eng_ver.get("OriginalFilename") == "Magpie.exe",
        "engine_version_product_name_muge_dlss5": eng_ver.get("ProductName") == "魔兽木哥DLSS5",
        "engine_version_copyright_xu": eng_ver.get("LegalCopyright") == "Copyright © 2021-2025 Xu",
        "engine_pdb_is_magpie_pdb_and_guid_matches": bool(
            eng_pdb and eng_pdb["pdb_path"].endswith("MAGPIE.PDB") and eng_pdb["guid"] == EXPECTED_RSDS_GUID
        ),
        "engine_commit_38416983_at_0x5a6ed0": s1_off == 0x5a6ed0,
        "engine_muge_d4_pacing_at_0x5a6f60": (s2_off == 0x5a6f60 and gap_bytes == b"\x00\x00\x00"),
        "engine_same_compiled_function_func9936_xrefs_748b": bool(
            same_compiled_function
            and s1_func is not None
            and s1_func["func_index"] == 9936
            and s1_func["begin_rva"] == "0x2efbd0"
            and s1_func["end_rva"] == "0x2f2429"
            and s1_xrefs == [0x2f165b]
            and s2_xrefs == [0x2f136f]
            and xref_distance == 748
        ),
        "engine_v068_0_removed_string_absent": not old_v068_0_present,
        "exact_29_saog0721_cpp": len(saog_exclusive_cpps) == 29,
        "engine_hardcoded_saog0721_urls_count_9": len(saog_urls) == 9,
        "engine_tier_flags_present_3": len(engine_tier_flags_found) == 3,
        "engine_embedded_custom_hlsl_ge_195kb": custom_hlsl_total_bytes >= 195 * 1024,
        "dotnet_gpl_source_claim_present": any("对应源码和许可证随程序提供" in x["text"] for x in gpl_source_claims),
        "dotnet_membership_gating_present": any("开通会员版本请添加木哥微信" in x["text"] for x in gating_and_membership_strings),
        "pri_reskin_blunder_zh_starts_0x270ed4": any(
            x["tag"] == "reskin_blunder_extract_zh" and x["offset"] == "0x270ed4" for x in pri_traces
        ),
        "proprietary_muge0501_blobs_count_6": len(muge0501_blobs) == 6,
        "embedded_rsa_public_keys_count_2": len(rsa_public_keys) == 2,
    }

    report: Dict[str, Any] = {
        "schema_version": "2.0.0",
        "verified_at_utc": datetime.now(timezone.utc).isoformat(),
        "redacted": redact,
        "static_analysis_only": True,
        "executed_any_target_binary": False,
        "all_checks_passed": all(assertions.values()),
        "assertions": assertions,
        "outer_installer": {
            "filename": target_path.name,
            "size_bytes": outer_size,
            "sha256": outer_sha256,
            "pe_timestamp_utc": outer_ts_utc,
            "authenticode": outer_sig,
            "version_info": outer_ver,
            "clr_runtime_version": clr["runtime_version"],
            "clr_manifest_resource_count": len(resources),
            "clr_user_string_count": len(us_entries),
            "clr_user_string_empty_indices": empty_us_indices,
        },
        "payload_zip": {
            "resource_name": "muge.payload",
            "size_bytes": len(payload_bytes),
            "sha256": payload_sha256,
            "total_files": len(payload_files),
            "license_notice_files_count": len(license_notice_files),
            "license_notice_files": sorted(license_notice_files),
            "source_code_files_count": len(source_code_files),
            "source_code_files": source_code_files,
            "payload_hashes_json_checked": payload_hashes_checked,
            "payload_hashes_json_mismatches": payload_hashes_mismatches,
            "license_magpie_txt": {
                "present": bool(gpl_raw),
                "size_bytes": len(gpl_raw),
                "sha256": gpl_sha256,
            },
            "third_party_notices_md_attribution_anchor": {
                "present": bool(notices_raw),
                "raw_size_bytes": len(notices_raw),
                "lf_size_bytes": len(notices_lf),
                "raw_sha256": sha256_bytes(notices_raw),
                "lf_sha256": notices_lf_sha256,
                "matches_saog0721_v068_experimental_range": notices_lf_sha256 == EXPECTED_NOTICES_LF_SHA256,
            },
        },
        "engine_binary": {
            "filename": "Muge.Engine.exe",
            "size_bytes": len(eng_bytes),
            "sha256": eng_sha256,
            "version_info": eng_ver,
            "rsds_pdb": eng_pdb,
            "commit_38416983_same_function_proof": {
                "saog0721_xessfg_log_file_offset": hex(s1_off) if s1_off != -1 else None,
                "saog0721_xessfg_log_rva": hex(s1_rva) if s1_rva is not None else None,
                "saog0721_xessfg_log_text": s1_needle.decode("ascii"),
                "saog0721_text_lea_xref_rvas": [hex(x) for x in s1_xrefs],
                "muge_d4_pacing_file_offset": hex(s2_off) if s2_off != -1 else None,
                "muge_d4_pacing_rva": hex(s2_rva) if s2_rva is not None else None,
                "muge_d4_pacing_text": s2_text,
                "muge_d4_pacing_text_lea_xref_rvas": [hex(x) for x in s2_xrefs],
                "xref_distance_bytes": xref_distance,
                "same_compiled_function": same_compiled_function,
                "enclosing_pdata_function": s1_func,
                "rdata_separator_hex": gap_bytes.hex(),
                "v068_0_removed_string_absent": not old_v068_0_present,
            },
            "saog0721_exclusive_cpp_count": len(saog_exclusive_cpps),
            "saog0721_exclusive_magpie_core_cpp_count": len(saog_core_cpps),
            "saog0721_exclusive_cpps": saog_exclusive_cpps,
            "hardcoded_saog0721_urls_count": len(saog_urls),
            "hardcoded_saog0721_urls": saog_urls,
            "engine_tier_flags": engine_tier_flags_found,
            "embedded_custom_hlsl_not_in_saog0721": {
                "raw_block_count": len(custom_hlsl_blocks),
                "raw_total_bytes": custom_hlsl_total_bytes,
                "raw_total_lines": custom_hlsl_total_lines,
                "deduplicated_unique_bytes": unique_hlsl_bytes,
                "deduplicated_unique_lines": unique_hlsl_lines,
                "blocks": custom_hlsl_blocks,
            },
        },
        "dotnet_frontend_strings": {
            "external_urls": dotnet_urls,
            "modified_source_repo_urls_count": len(dotnet_modified_source_repo_urls),
            "gpl_source_claims": gpl_source_claims,
            "gating_and_membership_strings": gating_and_membership_strings,
        },
        "resources_pri": {
            "size_bytes": len(pri_bytes),
            "sha256": sha256_bytes(pri_bytes),
            "traces": pri_traces,
        },
        "proprietary_format_frontend_resources": {
            "note": "High-entropy MUGE0501-header blobs & RSA public keys embedded in the .NET frontend container (Muge.Engine.exe itself is plaintext).",
            "muge0501_blobs_count": len(muge0501_blobs),
            "muge0501_blobs": muge0501_blobs,
            "rsa_public_keys_count": len(rsa_public_keys),
            "rsa_public_keys": rsa_public_keys,
            "update_package_extension": "*.mumu",
        },
    }

    return redact_obj(report, redact)


def print_summary(rep: Dict[str, Any]) -> None:
    mode = "REDACTED (Public Release Mode)" if rep["redacted"] else "FULL (Local Archive Mode)"
    print("=" * 78)
    print(f"MUGE5-V0.5-Basic Static Technical Verification v2.0  [{mode}]")
    print("=" * 78)
    o = rep["outer_installer"]
    print(f"[1] Outer EXE       : {o['filename']} ({o['size_bytes']:,} bytes)")
    print(f"    SHA-256         : {o['sha256']}")
    print(f"    PE Timestamp    : {o['pe_timestamp_utc']} | Authenticode: {o['authenticode'].get('Status') or o['authenticode'].get('status')}")
    print(f"    CLR Metadata    : {o['clr_manifest_resource_count']} resources | {o['clr_user_string_count']} #US entries (empty idx: {o['clr_user_string_empty_indices']})")

    p = rep["payload_zip"]
    tpn = p["third_party_notices_md_attribution_anchor"]
    print(f"[2] muge.payload ZIP: {p['total_files']} files | License/notice texts: {p['license_notice_files_count']} | Source files: {p['source_code_files_count']}")
    print(f"    LICENSE-Magpie  : present={p['license_magpie_txt']['present']} ({p['license_magpie_txt']['sha256'][:16]}...)")
    print(f"    THIRD-PARTY LF  : {tpn['lf_sha256']} (matches v0.6.8-exp range: {tpn['matches_saog0721_v068_experimental_range']})")

    e = rep["engine_binary"]
    ev = e["version_info"]
    c = e["commit_38416983_same_function_proof"]
    fn = c["enclosing_pdata_function"]
    print(f"[3] Muge.Engine.exe : {e['size_bytes']:,} bytes | SHA-256: {e['sha256'][:16]}...")
    print(f"    VersionInfo     : OriginalFilename={ev.get('OriginalFilename')} | ProductName={ev.get('ProductName')} | Copyright={ev.get('LegalCopyright')}")
    print(f"    RSDS PDB        : {e['rsds_pdb']['pdb_path']} (GUID {e['rsds_pdb']['guid']})")
    print(f"    Same Function   : .pdata func[{fn['func_index']}] ({fn['begin_rva']}..{fn['end_rva']})")
    print(f"      - SAOG0721    : file {c['saog0721_xessfg_log_file_offset']} (RVA {c['saog0721_xessfg_log_rva']}) <- .text lea {c['saog0721_text_lea_xref_rvas']}")
    print(f"      - MUGE D4     : file {c['muge_d4_pacing_file_offset']} (RVA {c['muge_d4_pacing_rva']}) <- .text lea {c['muge_d4_pacing_text_lea_xref_rvas']} (delta={c['xref_distance_bytes']} B)")
    print(f"    SAOG0721 .cpp   : {e['saog0721_exclusive_cpp_count']} exclusive files ({e['saog0721_exclusive_magpie_core_cpp_count']} in Magpie.Core + {e['saog0721_exclusive_cpp_count'] - e['saog0721_exclusive_magpie_core_cpp_count']} in Magpie/custom build)")
    print(f"    Hardcoded URLs  : {e['hardcoded_saog0721_urls_count']} x https://github.com/SAOG0721/Magpie/...")
    hlsl = e["embedded_custom_hlsl_not_in_saog0721"]
    flags_str = ", ".join(f"{x['flag']}@{x['file_offset']}" for x in e["engine_tier_flags"])
    print(f"    Engine Tier/HLSL: flags=[{flags_str}] | custom HLSL={hlsl['deduplicated_unique_bytes']:,} B dedup ({hlsl['deduplicated_unique_lines']:,} lines; raw {hlsl['raw_total_bytes']:,} B / {hlsl['raw_block_count']} blocks)")

    d = rep["dotnet_frontend_strings"]
    print(f"[4] Frontend #US    : {len(d['gpl_source_claims'])} GPL statements | {len(d['gating_and_membership_strings'])} gating/membership strings | Mod-source repo URLs: {d['modified_source_repo_urls_count']}")
    for item in d["gpl_source_claims"]:
        first_line = item["text"].splitlines()[0]
        print(f"      - [{item['token']}] {first_line}")

    print(f"[5] resources.pri   : {len(rep['resources_pri']['traces'])} reskin / SAOG0721 traces (string-start offsets)")
    for b in rep["resources_pri"]["traces"][:4]:
        print(f"      - [{b['tag']} @ {b['offset']}] {b['text'][:92]}")

    pf = rep["proprietary_format_frontend_resources"]
    blob_names = ", ".join(x["name"] for x in pf["muge0501_blobs"])
    print(f"[6] Frontend Blobs  : {pf['muge0501_blobs_count']} x MUGE0501 high-entropy resources ({blob_names}) | {pf['rsa_public_keys_count']} x RSA public keys")

    print("-" * 78)
    passed = sum(1 for v in rep["assertions"].values() if v)
    total = len(rep["assertions"])
    failed = [k for k, v in rep["assertions"].items() if not v]
    print(f"ASSERTIONS: {passed}/{total} PASSED | ALL_CHECKS_PASSED = {rep['all_checks_passed']}")
    if failed:
        print(f"FAILED CHECKS: {', '.join(failed)}")
    print("=" * 78)


def main() -> int:
    if hasattr(sys.stdout, "reconfigure"):
        try:
            sys.stdout.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    ap = argparse.ArgumentParser(
        description="Static, zero-execution technical forensic verifier for MUGE5-V0.5-Basic-838302336a.exe"
    )
    ap.add_argument("target_exe", type=Path, help="Path to MUGE5-V0.5-Basic-838302336a.exe")
    ap.add_argument("--redact", action="store_true", help="Redact local paths and private identifiers for public release")
    ap.add_argument("--json-out", type=Path, default=None, help="Write full structured JSON report to this path")
    ap.add_argument("--skip-authenticode", action="store_true", help="Skip Windows PowerShell Authenticode check on outer EXE")
    args = ap.parse_args()

    report = run_verification(
        args.target_exe,
        redact=args.redact,
        skip_authenticode=args.skip_authenticode,
    )
    print_summary(report)

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"JSON report written to: {args.json_out}")

    return 0 if report["all_checks_passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
