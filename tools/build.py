"""Compile every bootloader with the ARM compiler and map its addresses to C lines."""
import json, re, shutil, subprocess, sys
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parent.parent
BOOT, BUILD, LIB = ROOT / "boot", ROOT / "build", ROOT / "third_party/mldsa-native-2.1.0"
CC = "arm-none-eabi-gcc"
BASE = ["-mcpu=cortex-m4", "-mthumb", "-mfloat-abi=soft", "-std=c11", "-ffreestanding", "-g", "-fno-common",
        "-Wall", "-Wextra", "-Werror", f"-ffile-prefix-map={ROOT}=."]
OPTS, LEVELS = ("O0", "O2", "Os"), (0, 1, 2)


def run(*cmd, **kw):
    r = subprocess.run([str(c) for c in cmd], capture_output=True, text=True, **kw)
    if r.returncode:
        sys.exit(f"{cmd[0]} failed:\n{r.stderr}")
    return r.stdout


def build(name, opt, sources, defines=(), lib=None):
    out = BUILD / name
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir(parents=True)
    objs = []
    inc = ["-I", BOOT, "-I", BOOT / "include"]
    if lib:
        inc += ["-I", lib, '-DMLD_CONFIG_FILE="mldsa_config.h"']
        sources = [*sources, lib / "mldsa_native.c"]
    for src in [BOOT / "startup.c", *sources, BOOT / "libc_min.c"]:
        obj = out / (Path(src).stem + ".o")
        # The compiler would otherwise turn the loops in memcpy into calls to memcpy.
        extra = ["-fno-tree-loop-distribute-patterns"] if Path(src).stem == "libc_min" else []
        run(CC, *BASE, f"-{opt}", *defines, *extra, *inc, "-c", src, "-o", obj)
        objs.append(obj)
    elf = out / "boot.elf"
    run(CC, *BASE, f"-{opt}", "-nostdlib", "-T", BOOT / "link.ld", "-Wl,--build-id=none", f"-Wl,-Map,{out / 'boot.map'}",
        *objs, "-lgcc", "-o", elf)
    run("arm-none-eabi-objcopy", "-O", "binary", elf, out / "boot.bin")
    (out / "boot.dis").write_text(run("arm-none-eabi-objdump", "-d", "-S", elf))
    write_map(elf, out / "map.json")
    return out


def write_map(elf, target):
    """Address -> C function and line, for every instruction, using addr2line."""
    with open(elf, "rb") as f:
        e = ELFFile(f)
        text = e.get_section_by_name(".text")
        base, size = text["sh_addr"], text["sh_size"]
        syms = sorted((s["st_value"] & ~1, s["st_size"], s.name) for s in e.get_section_by_name(".symtab").iter_symbols()
                      if s["st_info"]["type"] == "STT_FUNC")
        marks = sorted((s["st_value"], s.name[1]) for s in e.get_section_by_name(".symtab").iter_symbols()
                       if re.match(r"\$[td]", s.name) and base <= s["st_value"] < base + size)
        named = {s.name: s["st_value"] & ~1 for s in e.get_section_by_name(".symtab").iter_symbols()
                 if s.name and not s.name.startswith("$")}
    dis = run("arm-none-eabi-objdump", "-d", elf)
    addrs = [int(m[1], 16) for m in re.finditer(r"^\s*([0-9a-f]+):\t[0-9a-f]", dis, re.M)]
    raw = run("arm-none-eabi-addr2line", "-e", elf, "-f", "-i", "-a", input="\n".join(hex(a) for a in addrs) + "\n")
    table = {}
    for block in re.split(r"^0x", raw, flags=re.M)[1:]:
        lines = block.strip().split("\n")
        addr, frames = int(lines[0], 16), []
        for fn, loc in zip(lines[1::2], lines[2::2]):
            path, _, ln = loc.partition(" ")[0].rpartition(":")
            path = re.sub(r"^.*?(boot|third_party|build)/", r"\1/", path.replace("/work/", ""))
            frames.append([fn, path, int(ln) if ln.isdigit() else 0])
        table[addr] = frames
    target.write_text(json.dumps(dict(functions=syms, marks=marks, symbols=named, lines=table)))


def patched_library():
    """Level 2 uses a copy of the library with boot/level2.patch applied. The original stays as it is."""
    copy = BUILD / "mldsa-level2"
    shutil.rmtree(copy, ignore_errors=True)
    shutil.copytree(LIB, copy)
    run("patch", "-p1", "--fuzz=0", "-d", copy, "-i", BOOT / "level2.patch")
    return copy


def all_builds():
    BUILD.mkdir(exist_ok=True)
    hard = patched_library()
    jobs = [(f"stage1-{opt}", opt, [BOOT / "compare32.c"]) for opt in OPTS]
    for level in LEVELS:
        src = [BOOT / ("boot_level0.c" if level == 0 else "boot_hardened.c"), BOOT / "public_key.c"]
        if level == 2:
            src.append(BOOT / "hard_compare.c")
        jobs += [(f"level{level}-{opt}", opt, src, [f"-DLEVEL={level}"], hard if level == 2 else LIB) for opt in OPTS]
    with ThreadPoolExecutor(4) as pool:
        for out in pool.map(lambda j: build(*j), jobs):
            print("built", out.name)


if __name__ == "__main__":
    all_builds()
