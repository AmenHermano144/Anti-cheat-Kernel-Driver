#!/usr/bin/env python3
"""compute the values the backend needs for a Core_ac build.

mirrors src/self_integrity.c byte for byte:
  image hash   = sha256("coreac-self-v1\\0\\0" || { rva, size, sha256(section') }*)
  attest       = sha256("coreac-attest-v1" || image hash || safeboot u32 || kd u8 || 3x00)

section' is every executable, non-discardable section padded to its virtual
size, with each DIR64 fixup that fits inside it rewritten to (value - ImageBase),
i.e. back to an rva. the driver does the same with its live base, so both
sides agree no matter where the loader mapped the image.

the "clean" attest assumes SafeBootMode == 0 and no kernel debugger attached;
that is the value the companion must fold into the session kdf.

usage:
    python tools/self_hash.py build/Release/Core_ac.sys
"""

import hashlib
import struct
import sys

IMAGE_SCN_MEM_EXECUTE = 0x20000000
IMAGE_SCN_MEM_DISCARDABLE = 0x02000000
IMAGE_REL_BASED_ABSOLUTE = 0
IMAGE_REL_BASED_DIR64 = 10
MAX_SECTIONS = 16
MAX_RELOCS = 4096
M64 = (1 << 64) - 1

IMAGE_LABEL = b"coreac-self-v1\x00\x00"
ATTEST_LABEL = b"coreac-attest-v1"


def parse(path):
    data = open(path, "rb").read()
    if data[:2] != b"MZ":
        sys.exit("not a pe file")
    e_lfanew = struct.unpack_from("<I", data, 0x3C)[0]
    if data[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
        sys.exit("bad nt signature")

    fh = e_lfanew + 4
    nsec, = struct.unpack_from("<H", data, fh + 2)
    opt_size, = struct.unpack_from("<H", data, fh + 16)
    opt = fh + 20
    if struct.unpack_from("<H", data, opt)[0] != 0x20B:
        sys.exit("expected pe32+")
    image_base, = struct.unpack_from("<Q", data, opt + 24)
    reloc_rva, reloc_size = struct.unpack_from("<II", data, opt + 112 + 5 * 8)

    sections = []
    for i in range(nsec):
        off = opt + opt_size + i * 40
        vsize, va, rawsize, rawptr = struct.unpack_from("<IIII", data, off + 8)
        ch, = struct.unpack_from("<I", data, off + 36)
        sections.append(dict(va=va, vsize=vsize, rawsize=rawsize, rawptr=rawptr, ch=ch))
    return data, image_base, reloc_rva, reloc_size, sections


def rva_to_off(sections, rva):
    for s in sections:
        if s["va"] <= rva < s["va"] + max(s["vsize"], s["rawsize"]):
            return s["rawptr"] + (rva - s["va"])
    raise ValueError(f"rva {rva:#x} not in any section")


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__)

    data, image_base, reloc_rva, reloc_size, sections = parse(sys.argv[1])

    hashed = [s for s in sections
              if s["ch"] & IMAGE_SCN_MEM_EXECUTE
              and not s["ch"] & IMAGE_SCN_MEM_DISCARDABLE
              and s["vsize"]][:MAX_SECTIONS]
    if not hashed:
        sys.exit("no executable sections")

    def section_for(rva):
        for s in hashed:
            if s["va"] <= rva < s["va"] + s["vsize"]:
                return s
        return None

    relocs = []
    odd = 0
    if reloc_rva and reloc_size:
        cur = rva_to_off(sections, reloc_rva)
        end = cur + reloc_size
        while cur + 8 <= end:
            block_va, block_size = struct.unpack_from("<II", data, cur)
            if block_size < 8 or cur + block_size > end:
                break
            for j in range((block_size - 8) // 2):
                e, = struct.unpack_from("<H", data, cur + 8 + j * 2)
                typ, rva = e >> 12, block_va + (e & 0xFFF)
                if typ == IMAGE_REL_BASED_ABSOLUTE or section_for(rva) is None:
                    continue
                if typ != IMAGE_REL_BASED_DIR64:
                    odd += 1
                    continue
                if len(relocs) < MAX_RELOCS:
                    relocs.append(rva)
            cur += block_size

    msg = bytearray(IMAGE_LABEL)
    for s in hashed:
        raw = data[s["rawptr"]:s["rawptr"] + min(s["rawsize"], s["vsize"])]
        buf = bytearray(raw.ljust(s["vsize"], b"\x00"))
        for rva in relocs:
            if rva < s["va"] or rva + 8 > s["va"] + s["vsize"]:
                continue
            off = rva - s["va"]
            v, = struct.unpack_from("<Q", buf, off)
            struct.pack_into("<Q", buf, off, (v - image_base) & M64)
        msg += struct.pack("<II", s["va"], s["vsize"]) + hashlib.sha256(buf).digest()
        print(f"section rva={s['va']:#08x} size={s['vsize']:#08x}")

    image_hash = hashlib.sha256(msg).digest()
    attest = hashlib.sha256(ATTEST_LABEL + image_hash + struct.pack("<I", 0) + b"\x00" * 4).digest()

    print(f"dir64 fixups in code : {len(relocs)}" + (f" (+{odd} non-dir64, driver will flag)" if odd else ""))
    print(f"image hash           : {image_hash.hex()}")
    print(f"clean attest digest  : {attest.hex()}")


if __name__ == "__main__":
    main()
