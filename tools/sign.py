"""Make one good firmware image and many altered ones, signed with ML-DSA-44.

The signing key is a throwaway test key made from a fixed text, so nobody should
trust it. Signing uses fresh randomness, so the images are made once and kept.
"""
import hashlib, json, random, struct, subprocess, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import mldsa

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "firmware" / "images"
MAGIC, HEADER, SIG = 0x424C4350, 32, 2420
CONTEXT = b"pqclab-secure-boot"
GOOD_MARK, EVIL_MARK = 0x600DB007, 0x0BADB007


def key(name):
    return mldsa.MLDSA44PrivateKey.from_seed_bytes(hashlib.sha256(name.encode()).digest())


def compile_payload(marker, work):
    work.mkdir(parents=True, exist_ok=True)
    elf, raw = work / f"{marker:08x}.elf", work / f"{marker:08x}.bin"
    subprocess.run(["arm-none-eabi-gcc", "-mcpu=cortex-m4", "-mthumb", "-Os", "-ffreestanding", "-nostdlib",
                    "-Wl,--build-id=none", f"-DMARKER={marker:#x}", "-T", ROOT / "firmware/payload.ld", "-Wl,-e,start",
                    ROOT / "firmware/payload.c", "-o", elf], check=True)
    subprocess.run(["arm-none-eabi-objcopy", "-O", "binary", elf, raw], check=True)
    return raw.read_bytes()


def header(size, version=1, entry=0, magic=MAGIC, hsize=HEADER):
    return struct.pack("<8I", magic, hsize, size, version, entry, 0, 0, 0)


def flip(data, bit):
    out = bytearray(data)
    out[bit // 8] ^= 1 << (bit % 8)
    return bytes(out)


def main():
    rng = random.Random("pqclab images v1")
    k, other = key("pqclab P01 TEST KEY - do not trust"), key("pqclab P01 OTHER KEY - do not trust")
    pub = k.public_key().public_bytes_raw()
    good_fw = compile_payload(GOOD_MARK, ROOT / "build/firmware")
    evil_fw = compile_payload(EVIL_MARK, ROOT / "build/firmware")
    assert len(good_fw) == len(evil_fw)
    body, evil = header(len(good_fw)) + good_fw, header(len(evil_fw)) + evil_fw
    sig = k.sign(body, CONTEXT)
    assert len(sig) == SIG and len(pub) == 1312
    k.public_key().verify(sig, body, CONTEXT)
    n, images = len(good_fw), []

    def add(name, kind, data):
        images.append((name, kind, data))

    # The image used in the fault experiments: different firmware, borrowed signature.
    add("evil", "other firmware with the good image's signature", evil + sig)
    for bit in sorted(rng.sample(range(HEADER * 8, (HEADER + n) * 8), 40)):
        add(f"payload-bit-{bit}", "one bit of the firmware flipped", flip(body, bit) + sig)
    for bit in sorted(rng.sample(range(HEADER * 8), 16)):
        add(f"header-bit-{bit}", "one bit of the header flipped", flip(body, bit) + sig)
    # ML-DSA-44 signature = hash (32) | z (2304) | hints (84)
    for part, lo, hi, count in (("hash", 0, 32, 12), ("z", 32, 2336, 24), ("hint", 2336, 2420, 12)):
        for bit in sorted(rng.sample(range(lo * 8, hi * 8), count)):
            add(f"sig-{part}-bit-{bit}", f"one bit of the signature's {part} part flipped", body + flip(sig, bit))
    add("sig-zeros", "signature is all zeros", body + bytes(SIG))
    add("sig-ones", "signature is all 0xFF", body + b"\xff" * SIG)
    add("sig-random", "signature is random bytes", body + rng.randbytes(SIG))
    add("sig-other-key", "signed with a different key", body + other.sign(body, CONTEXT))
    add("sig-other-context", "signed for a different purpose", body + k.sign(body, b"something-else"))
    add("sig-no-context", "signed without the purpose text", body + k.sign(body))
    add("sig-payload-only", "signature covers the firmware but not the header", body + k.sign(good_fw, CONTEXT))
    add("sig-rotated", "signature bytes moved along by one", body + sig[1:] + sig[:1])
    add("size-smaller", "header claims a shorter firmware", header(n - 4) + good_fw + sig)
    add("size-zero", "header claims no firmware", header(0) + good_fw + sig)
    add("size-huge", "header claims a very large firmware", header(0xFFFFFFF0) + good_fw + sig)
    add("entry-moved", "start address changed", header(n, entry=4) + good_fw + sig)
    add("entry-outside", "start address outside the firmware", header(n, entry=n) + good_fw + sig)
    add("version-changed", "version number changed", header(n, version=2) + good_fw + sig)
    add("empty-slot", "nothing in the slot (all 0xFF)", b"\xff" * len(body + sig))
    add("halves-swapped", "firmware halves swapped", body[:HEADER] + good_fw[n // 2:] + good_fw[:n // 2] + sig)

    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "good.bin").write_bytes(body + sig)
    blob, index = b"", []
    for name, kind, data in images:
        assert data != body + sig, name
        index.append(dict(name=name, kind=kind, offset=len(blob), size=len(data)))
        blob += data
    (OUT / "altered.bin").write_bytes(blob)
    sha = {f: hashlib.sha256((OUT / f).read_bytes()).hexdigest() for f in ("good.bin", "altered.bin")}
    (OUT / "index.json").write_text(json.dumps(dict(payload_size=n, sha256=sha, altered=index), indent=1) + "\n")
    rows = "\n".join("    " + " ".join(f"0x{b:02x}," for b in pub[i:i + 16]) for i in range(0, len(pub), 16))
    (ROOT / "boot/public_key.c").write_text(
        '/* Made by tools/sign.py from the test key. */\n#include "platform.h"\n'
        f"const uint8_t boot_public_key[1312] = {{\n{rows}\n}};\n")
    print(f"good image: {len(body + sig)} bytes, altered images: {len(images)}")


if __name__ == "__main__":
    if (OUT / "index.json").exists() and "--force" not in sys.argv:
        print("images already made, keeping them (use --force to make new ones)")
    else:
        main()
