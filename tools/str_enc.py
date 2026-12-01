#!/usr/bin/env python3
"""emit c arrays for CoreStrDecodeA/W.

keystream must stay in lockstep with CoreStrDecode in src/strings.c:
    ks_block(n) = splitmix64_finalizer(seed ^ (n * 0x9E3779B97F4A7C15))
    enc[i]      = plain[i] ^ byte(ks_block(i >> 3), i & 7)

usage:
    python tools/str_enc.py kEncPciDriver "\\Driver\\pci"
    python tools/str_enc.py --decode 0x1234... 0xAB,0xCD,...
"""

import argparse
import secrets
import sys

M64 = (1 << 64) - 1
GOLDEN = 0x9E3779B97F4A7C15


def splitmix(x):
    x &= M64
    x ^= x >> 30
    x = (x * 0xBF58476D1CE4E5B9) & M64
    x ^= x >> 27
    x = (x * 0x94D049BB133111EB) & M64
    x ^= x >> 31
    return x


def keystream(seed, n):
    out = bytearray()
    block = 0
    while len(out) < n:
        ks = splitmix(seed ^ ((block * GOLDEN) & M64))
        out += ks.to_bytes(8, "little")
        block += 1
    return bytes(out[:n])


def encode(plain, seed):
    data = plain.encode("ascii")
    return bytes(a ^ b for a, b in zip(data, keystream(seed, len(data))))


def emit(name, plain, seed):
    enc = encode(plain, seed)
    rows = []
    for i in range(0, len(enc), 12):
        rows.append("    " + ", ".join(f"0x{b:02X}" for b in enc[i:i + 12]))
    seed_name = name.replace("kEnc", "kSeed", 1) if name.startswith("kEnc") else name + "Seed"
    print(f"// \"{plain}\"")
    print(f"static const UCHAR {name}[] = {{")
    print(",\n".join(rows))
    print("};")
    print(f"#define {seed_name} 0x{seed:016X}ULL")
    print()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--decode", nargs=2, metavar=("SEED", "BYTES"))
    ap.add_argument("--seed", type=lambda v: int(v, 0))
    ap.add_argument("pairs", nargs="*", help="name text [name text ...]")
    args = ap.parse_args()

    if args.decode:
        seed = int(args.decode[0], 0)
        enc = bytes(int(b, 0) for b in args.decode[1].split(","))
        print(bytes(a ^ b for a, b in zip(enc, keystream(seed, len(enc)))).decode("ascii", "replace"))
        return

    if not args.pairs or len(args.pairs) % 2:
        ap.error("expected name/text pairs")

    for name, text in zip(args.pairs[0::2], args.pairs[1::2]):
        try:
            text.encode("ascii")
        except UnicodeEncodeError:
            sys.exit(f"{name}: only ascii is supported (wide decode widens each byte)")
        emit(name, text, args.seed if args.seed is not None else secrets.randbits(64))


if __name__ == "__main__":
    main()
