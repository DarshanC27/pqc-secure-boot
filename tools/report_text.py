"""The words around the numbers, and the layout of results.html. Called by report.py."""
import html, json, re

OPTS, LEVELS = ("O0", "O2", "Os"), (0, 1, 2)
BUILDS = [f"level{lv}-{o}" for lv in LEVELS for o in OPTS]
AREAS = {"boot": "Bootloader code", "lib": "Signature library", "help": "Memory helper (memset)"}

LINKS = {
    "ches": ("Fault Attacks on ECC Signature Verification, CHES 2025", "https://artifacts.iacr.org/tches/2025/a42/"),
    "bauer": ("Bauer and De Santis, fault attacks on Dilithium and Falcon verification", "https://eprint.iacr.org/2025/2029"),
    "fips": ("FIPS 204, the ML-DSA standard", "https://csrc.nist.gov/pubs/fips/204/final"),
    "lib": ("mldsa-native", "https://github.com/pq-code-package/mldsa-native"),
}


def join(items):
    items = [str(i) for i in items]
    return items[0] if len(items) == 1 else ", ".join(items[:-1]) + " and " + items[-1]


def facts(d, rounds, index, con):
    (r1, r2, r3), f = rounds, {}
    f["r3"] = r3
    f["acc"] = {lv: [d["exact"][f"level{lv}-{o}"]["accepted"] for o in OPTS] for lv in LEVELS}
    f["boot"] = {lv: [d["exact"][f"level{lv}-{o}"]["area"]["boot"] for o in OPTS] for lv in LEVELS}
    f["exact_runs"] = sum(e["runs"] for e in d["exact"].values())
    f["sample_runs"] = sum(sum(k.values()) for s in d["sample"].values() for k in s.values())
    f["sample_hits"] = {b: sum(k["accepted"] for k in s.values()) for b, s in d["sample"].items()}
    f["per_kind"] = max((sum(k.values()) for s in d["sample"].values() for k in s.values()), default=0)
    f["hits_total"] = sum(f["sample_hits"].values())
    f["hits_level"] = {lv: sum(v for b, v in f["sample_hits"].items() if b[5] == str(lv)) for lv in LEVELS}
    f["population"] = {b: d["builds"][b]["decision"] - d["builds"][b]["check"] for b in BUILDS}
    f["seconds"] = sum(c[4] or 0 for c in d["campaigns"] if c[1] == "check")
    f["workers"] = max((c[5] or 0 for c in d["campaigns"]), default=0)
    f["altered"] = len(index["altered"])
    x = d["builds"]["level0-O2"]
    f["share"] = 100 * (x["decision"] - x["check"]) / x["good"]
    f["paired"] = paired(con)
    f["speed"] = {k[6:]: int(v) for k, v in con.execute("SELECT key, value FROM meta WHERE key LIKE 'speed level%'")}
    f["r1_start"] = [a for a in r1["accepted"] if a["region"] == "before" and a["build"][5] in "12"]
    f["r2"] = {b: v["count"] for b, v in r2["builds"].items()}
    f["left1"] = con.execute("SELECT build, kind, reg, insn, func, line FROM results WHERE outcome='accepted' AND build LIKE 'level1%' "
                             "AND region!='check' AND file LIKE 'boot/%' AND file NOT LIKE 'boot/libc%'").fetchall()
    f["sample_list"] = con.execute("SELECT build, kind, reg, address, insn, func, file, line FROM results WHERE region='check' AND outcome='accepted' "
                                   "ORDER BY build, step").fetchall()
    b0, b2 = d["builds"]["level0-O2"], d["builds"]["level2-O2"]
    f["extra_code"] = [d["builds"][f"level2-{o}"]["code"] - d["builds"][f"level0-{o}"]["code"] for o in OPTS]
    f["extra_steps"] = [d["builds"][f"level2-{o}"]["good"] - d["builds"][f"level0-{o}"]["good"] for o in OPTS]
    f["extra_code_o2"], f["extra_steps_o2"] = b2["code"] - b0["code"], 100 * (b2["good"] - b0["good"]) / b0["good"]
    f["most_hidden"] = max((3 / sum(k.values()) * f["population"][b] for b, s in d["sample"].items() for k in s.values() if not k["accepted"]), default=0)
    f["slot"], f["slot_bad"] = sum(d["slot"].values()), sum(d["slot_bad"].values())
    f["slot_by"] = d["slot"]
    return f


def answer(f):
    a = f["acc"]
    s = (f"With no protections, {join(a[0])} single faults got the bad firmware started (built with -O0, -O2 and -Os). "
         f"Protecting only the bootloader's own code left {join(a[1])}. ")
    if not any(a[2]):
        s += "Protecting the end of the signature check as well brought it to zero in all three builds. "
    else:
        s += f"Protecting the end of the signature check as well left {join(a[2])}. "
    return s


def sample_sentence(f):
    n = f"{f['sample_runs']:,}"
    if not f["hits_total"]:
        different = f" ({f['sample_runs'] // 3:,} different faults, tried at each of the three levels)" if f["paired"] else ""
        return (f"{n} runs with random faults inside the signature calculation itself{different} found none that worked. That doesn't prove there are none: "
                f"for each build and fault type the true rate is probably below 3 in {f['per_kind']:,}.")
    lv = f["hits_level"]
    return (f"A random sample of {n} faults inside the signature calculation itself found {f['hits_total']} that worked: "
            f"{lv[0]} at level 0, {lv[1]} at level 1 and {lv[2]} at level 2.")


def memset_sentence(d):
    n = {o: d["exact"][f"level1-{o}"]["area"]["help"] for o in OPTS}
    s = ""
    if n["O2"] or n["Os"]:
        s += "`memset` is this project's own small copy (`boot/libc_min.c`). It shows up at -O2 and -Os because it is called while an answer waits in a register, and it hands that register back. "
    if n["O0"]:
        s += ("At -O0, a skipped instruction can make `memset` use an old address, so it wipes the answer itself, and 0 means \"valid\" (measured in `results/memset-case.txt`). ")
    return s


def after_fix(d, f):
    was, now = f["r3"]["accepted"], d["exact"]["level1-O0"]
    s = f"The total for that build went from {was} to {now['accepted']}." if was != now["accepted"] else f"The total for that build is still {was}, though."
    if now["area"]["help"]:
        s += " The edit moved variables on the stack, and a different fault, in memset, started to work."
    return s


def paired(con):
    """Say plainly when the levels were tested with the same fault positions."""
    same, all_ = 0, 0
    for o in OPTS:
        sets = []
        for lv in LEVELS:
            sets.append({tuple(r) for r in con.execute(
                "SELECT r.step - b.check_starts, r.kind, r.reg FROM runs r JOIN campaigns c ON c.id = r.campaign JOIN builds b ON b.name = c.build "
                "WHERE c.build = ? AND c.region = 'check'", (f"level{lv}-{o}",))})
        same += len(sets[0] & sets[1] & sets[2])
        all_ += max(len(s) for s in sets)
    if not same or same < all_:
        return ""
    return (f"The seed picks the same positions at all three levels, because the calculation itself is the same code. That makes the levels easy to compare, "
            f"but these are {all_:,} different faults, each tried three times, and not {3 * all_:,} independent ones.")


def speed_sentence(f):
    if not f["speed"]:
        return ""
    (lo, slow), (hi, fast) = (pick((v, k) for k, v in f["speed"].items()) for pick in (min, max))
    return (f"The sample size came from the emulator's speed on this laptop: between {lo} ({slow}) and {hi} ({fast}) faults a second, "
            f"so {f['per_kind']:,} for each build and fault type fits in about an hour.\n\n")


def slot_sentence(f):
    """Runs in which the damaged program jumped into the image itself, past the check."""
    total, real = f["slot"] + f["slot_bad"], f["slot"]
    where = " (" + join(f"{b}: {n}" for b, n in f["slot_by"].items()) + ")" if real else ""
    return (f"In {total} runs, a damaged address made the processor jump into the image without passing the check. The emulated board doesn't let code run from there "
            f"before the image is accepted, so these count as crashes. " +
            (f"In {real} of them{where} the address would be a valid one on a real chip. " if real else "In all of them the address was not valid for this kind of processor anyway. ") +
            "A real product should set its memory protection unit the same way.")


def story_facts(d, f):
    lv = [d["exact"][f"level{i}-O2"]["accepted"] for i in LEVELS]
    runs = [d["exact"][f"level{i}-O2"]["runs"] for i in LEVELS]
    extra = [f["sample_hits"].get(f"level{i}-O2", 0) for i in LEVELS]
    note = (f"Saved results for the -O2 builds: every single fault in the startup and decision code, {runs[0]:,}, {runs[1]:,} and {runs[2]:,} pokes. "
            f"A random sample of the signature calculation " + (f"added {join(extra)}." if any(extra) else "found no more."))
    return dict(altered=f["altered"], levels=lv, result_note=note,
                limit_note="A poke in a computer is a model. Real chips can go wrong in other ways too. Ask: why do we use a pretend Beep, and not a real one?")


def markdown(d, f, t):
    a = f["acc"]
    left = "".join(f"\n- {b}: {'skip' if k == 'skip' else r + ' = 0 after'} `{i}` in `{fn}`, line {ln}" for b, k, r, i, fn, ln in f["left1"])
    r1b = {}
    for x in f["r1_start"]:
        r1b[x["build"]] = r1b.get(x["build"], 0) + 1
    hits = "".join(f"\n- {b}: {'skip' if k == 'skip' else r + ' = 0 after'} `{i}` at {ad}, `{fn}`, {fl} line {ln}" for b, k, r, ad, i, fn, fl, ln in f["sample_list"])
    L = {k: f"[{v[0]}]({v[1]})" for k, v in LINKS.items()}
    return f"""# Can one skipped instruction get bad firmware started?

A post-quantum secure bootloader (ML-DSA-44, Cortex-M4 code) tested against single faults in an emulator, then hardened.

## The question

How many single-instruction faults make the bootloader accept an image it should reject, and how much does each layer of protection reduce that number, at what cost in code size and instructions?

## The short answer

{answer(f)}Compared with no protection, level 2 adds {join(f['extra_code'])} bytes of code and {join(f['extra_steps'])} instructions (-O0, -O2, -Os). For -O2 that is {f['extra_steps_o2']:.3f}% more instructions.

{sample_sentence(f)}

So hardening the bootloader alone barely helps when the signature library underneath is not hardened. {L['ches']} pointed to the same gap in bootloaders that use elliptic-curve signatures. Here it is measured with ML-DSA.

## What was built

- **A signer** (`tools/sign.py`) that makes one good image and {f['altered']} altered ones.
- **A bootloader** (`boot/`) for a Cortex-M4 that uses {L['lib']} 2.1.0 to check the signature, then starts the image or halts.
- **Three versions of it:**

| Level | Protections |
|---|---|
| 0 | None: check once, then branch |
| 1 | Bootloader code only: unusual constants for results, every decision made twice, halting as the default, a step counter |
| 2 | Level 1, plus the final hash comparison done twice more in different ways, each leaving proof that its loop finished |

- **A fault harness** (`tools/emu.py`, `tools/campaign.py`) that runs the real machine code in the Unicorn emulator, applies one fault, and records what happened.

"The check done twice" at level 1 means that the *decision* about the library's answer is made twice. The signature calculation itself runs once, as in most bootloaders. Running the whole calculation twice would be a different protection. It would roughly double the start-up time, because the calculation is {f['share']:.1f}% of the instructions (level 0, -O2). It is listed under next steps.

## How it was measured

**Two fault types.** Either one instruction is skipped, or one register that an instruction has just written becomes zero. For the random sample, the instruction is picked first, then one of the registers it writes.

**One image.** The bad image is different firmware carrying the good image's signature. "Accepted" means that execution reached the first instruction of `launch_image`.

**Two campaigns.**
1. *Every instruction* before the signature check, and every instruction from the last hash calculation to the final jump: {f['exact_runs']:,} runs over nine builds.
2. *A random sample* of the signature calculation in between: {f['sample_runs']:,} runs in {f['seconds'] / 60:.0f} minutes with up to {f['workers']} workers, {f['per_kind']:,} for each build and fault type.

{speed_sentence(f)}A run that needs more than twice the normal number of instructions counts as hung.

## Results

### Warm-up: a 32-byte comparison

Before the bootloader, the harness was tried on a small routine (`boot/compare32.c`) that compares 32 bytes and starts the image if they match. Every possible fault was tested with bytes that don't match.

{t['stage1']}

### Every instruction in the start-up and decision code

{t['exact']}

At level 1, {"almost everything" if left else "everything"} that still works is outside the bootloader's own code. Where exactly it is inside the signature library is held back here, because other people maintain that code. {memset_sentence(d)}{("Left over in the bootloader's own code at level 1:" + left) if left else "In the bootloader's own code, nothing is left at level 1."}

### A random sample of the signature calculation

{t['sample']}

{f['paired']}

{'Accepted faults in the sample:' + hits if hits else 'No sampled fault was accepted. Read the zeros with care: the limit is a rate, and the calculation is millions of instructions long. In the longest build, up to about ' + format(int(round(f['most_hidden'], -2)), ',') + ' weak instructions could still be there without this sample noticing.'}

### What protection costs

{t['cost']}

## What it took to get level 2 right

The first version was not good enough. Three problems were found by measuring, not by reading the C code.

1. **Falling into the launch code.** In the first run, {len(f['r1_start'])} faults in the start-up code of levels 1 and 2 still worked ({join(f'{b}: {n}' for b, n in sorted(r1b.items()))}). Skipping the call to `boot_main` ran straight on into `launch_image`, because the linker had put it next. At -Os, skipping a branch in the loop that clears memory did the same. Levels 1 and 2 now have a stop after that call and a guard in front of `launch_image`. The first-run numbers are kept in `results/round1.json`.
2. **The compiler weakened the second check.** The machine code still had two checks, but at -O2 and -Os the second one compared a value with its own earlier copy. `tests/test_protections.py` damages one protected value and skips one instruction. Before the fix, this many combinations still booted: {join(f'{b}: {n}' for b, n in f['r2'].items())}. Now none do. Each check builds its own constant in a way the compiler can't see through. The numbers are kept in `results/round2.json`.
3. **An old value on the stack.** At level 1 with -O0, skipping the one instruction that stores the library's answer left whatever was on the stack before. That happened to be 0, which means "valid". The variable now starts as "bad", and that fault no longer works. {after_fix(d, f)} The earlier result is kept in `results/round3.json`.

The main campaign could not see the second problem, because other checks had already refused the image. That is a reason to test each protection separately.

## How far to trust the harness

- With no faults, all nine builds start the good image and refuse all {f['altered']} altered ones. OpenSSL gives the same verdict on every image.
- Skipping the final branch at level 0 is wrongly accepted, so the harness can see a failure.
- The skip fault was compared with really overwriting the instruction with a "do nothing" instruction. Both gave the same state and outcome. This caught a real mistake: Unicorn does not stop inside a conditional (IT) block, so faults there first landed one block too late. The harness now steps through those blocks itself.
- Stopping a run anywhere and continuing it changes nothing.
- The same random seed gives the same results, with different numbers of workers.

The full output is in `results/tests.txt`.

## Limits

- **Skipping an instruction in an emulator is a model of a real fault.** A real glitch can hit several instructions, turn one into another, or change data. There is no clock, pipeline or power supply here.
- **Only one fault for each start-up.** Two well-timed faults were not tried, and could well beat level 2: its extra checks are there to catch a single one.
- **The flags are never faulted directly,** only registers and skipped instructions.
- **The attacker here is simple.** They borrow a real signature. {L['bauer']} show that a signature made to fit one particular fault can do better. So these counts are a minimum, above all inside the signature calculation.
- **Wild jumps.** {slot_sentence(f)}
- **The zeros belong to these exact builds.** A different compiler version can undo a protection, and even a small edit moves data around and changes which faults work. Run the tests again after every change.
- mldsa-native states that fault attacks are outside its goals, so the level 1 result is not a bug in that library. This report gives only the total for it. Function names and lines are held back.

## Next steps

1. Add an attacker who makes signatures to fit a fault, and measure level 2 again.
2. Measure "run the whole signature check twice" as a fourth version.
3. Sample the signature calculation by function, with more runs where the data is closest to the verdict.
4. Repeat with SLH-DSA, which is mostly hashing.
5. Try the best and worst builds on a real Cortex-M4 board that you own.

## Versions and standards, checked on 22 December 2026

| Part | Version |
|---|---|
| ML-DSA standard | {L['fips']}, August 2024. NIST's list of possible corrections (31 July 2026) fixes wording, symbols and a few numbers, and says that it adds no technical requirements. The closest one to this project is the order of the two inputs to the final hash, and the library already uses the corrected order. |
| Signature library | mldsa-native 2.1.0 (November 2026), portable C, ML-DSA-44, low-memory setting |
| Compiler | arm-none-eabi-gcc 14.2.1 in Debian 13 |
| Emulator and disassembler | Unicorn 2.1.4, Capstone 5.0.9 |
| Signer | Python 3.13, cryptography 51.0.1 |

Exact file hashes are in `docker/requirements.txt` and `third_party/README.md`.
"""


def webpage(d, f, t, source):
    heat = {}
    for func, builds in d["heat"].items():
        heat[func] = {b: dict(file=x["file"], n=x["n"], a=x["a"], lines={ln: [v["n"], v["a"], v["hits"]] for ln, v in sorted(x["lines"].items())}) for b, x in builds.items()}
    bars = {b: [d["exact"][b]["area"][k] for k in AREAS] for b in BUILDS}
    data = dict(heat=heat, source=source, bars=bars, areas=list(AREAS.values()), builds=BUILDS)
    r2 = join(f"{n}" for b, n in f["r2"].items() if n)
    page = PAGE
    for k, v in {
        "ANSWER": re.sub(r"-O[02s]", r'<span class="nb">\g<0></span>', html.escape(answer(f))), "SAMPLE": html.escape(sample_sentence(f)), "EXACT": f"{f['exact_runs']:,}", "T_EXACT": t["exact"], "T_SAMPLE": t["sample"], "T_COST": t["cost"],
        "HIDDEN": f"{int(round(f['most_hidden'], -2)):,}", "R1": str(len(f["r1_start"])), "R2": r2, "ALTERED": str(f["altered"]), "SLOT": slot_sentence(f), "AFTER": after_fix(d, f),
        "DATA": json.dumps(data, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/"),
    }.items():
        page = page.replace("{{" + k + "}}", v)
    return page


PAGE = r"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Secure boot fault results</title>
<style>
:root { color-scheme: light; --page: #f9f9f9; --surface: #fff; --ink: #191919; --ink2: #5c5c5c; --line: #e7e7e7; --axis: #c2c2c2; --link: #1b64be;
  --s1: #257de0; --s2: #f47230; --s3: #00b894;
  --h0: #f2f2f2; --h1: #cce3fd; --h2: #9dc8f7; --h3: #6aabf1; --h4: #2370cd; --h5: #0f4a96; --t0: #6a6a6a; --t1: #191919; --t2: #191919; --t3: #191919; --t4: #fff; --t5: #fff; }
@media (prefers-color-scheme: dark) { :root { color-scheme: dark; --page: #0b0b0b; --surface: #191919; --ink: #efefef; --ink2: #a6a6a6; --line: #303030; --axis: #474747; --link: #84b9f3;
  --s1: #338ced; --s2: #e76624; --s3: #00a888;
  --h0: #242424; --h1: #0e3d7e; --h2: #1757ac; --h3: #2370cd; --h4: #6aabf1; --h5: #cce3fd; --t0: #9c9c9c; --t1: #fff; --t2: #fff; --t3: #fff; --t4: #0b0b0b; --t5: #0b0b0b; } }
* { box-sizing: border-box; }
body { margin: 0; background: var(--page); color: var(--ink); font: 16px/1.55 system-ui, -apple-system, "Segoe UI", sans-serif; }
main { max-width: 1120px; margin: 0 auto; padding: 40px 24px 72px; }
nav { display: flex; flex-wrap: wrap; gap: 6px 20px; font-size: 14px; margin-bottom: 26px; } nav b { font-weight: 600; margin-right: auto; }
h1 { font-size: 34px; line-height: 1.2; margin: 0 0 14px; text-wrap: balance; }
h2 { font-size: 22px; line-height: 1.3; margin: 44px 0 6px; }
h3 { font-size: 16px; margin: 0 0 10px; }
p { margin: 0 0 12px; max-width: 74ch; }
.lead { font-size: 19px; line-height: 1.5; }
.sub, .note { color: var(--ink2); }
.note { font-size: 14px; }
a { color: var(--link); }
.box { background: var(--surface); border: 1px solid var(--line); border-radius: 10px; padding: 18px 20px; margin: 14px 0; }
.legend { display: flex; flex-wrap: wrap; gap: 6px 20px; font-size: 14px; color: var(--ink2); margin-bottom: 14px; }
.legend i { display: inline-block; width: 12px; height: 12px; border-radius: 3px; margin-right: 7px; vertical-align: -1px; }
.panels { display: grid; grid-template-columns: repeat(3, 1fr); gap: 28px; }
.bar { display: grid; grid-template-columns: 58px 1fr; align-items: center; gap: 8px; margin: 8px 0; font-size: 14px; }
.track { display: flex; align-items: center; height: 26px; border-left: 1px solid var(--axis); }
.seg { height: 20px; margin-right: 2px; border: 0; padding: 0; min-width: 4px; cursor: default; }
.seg:last-of-type { border-radius: 0 4px 4px 0; }
.track b { margin-left: 6px; font-variant-numeric: tabular-nums; }
.scroll { overflow-x: auto; }
table { border-collapse: collapse; font-size: 14px; width: 100%; font-variant-numeric: tabular-nums; }
th, td { padding: 7px 10px; text-align: right; border-bottom: 1px solid var(--line); vertical-align: bottom; }
th:first-child, td:first-child { text-align: left; }
thead th { color: var(--ink2); font-weight: 600; }
tbody th { font-weight: 500; white-space: nowrap; }
details { margin-top: 12px; } summary { cursor: pointer; color: var(--link); font-size: 14px; }
.heat { table-layout: fixed; min-width: 820px; } .heat th, .heat td { border: 0; padding: 2px; text-align: center; }
.heat th:first-child { width: 232px; text-align: left; padding-right: 10px; }
.heat thead th { font-size: 13px; padding: 2px 2px 6px; }
.heat tbody th { font: 13px/1.3 ui-monospace, Consolas, monospace; overflow: hidden; text-overflow: ellipsis; }
.heat .gap { padding-left: 12px; }
.heat th, .heat td { vertical-align: middle; }
.nb { white-space: nowrap; }
.heat button { width: 100%; height: 34px; border: 0; border-radius: 5px; font: 600 14px system-ui, sans-serif; cursor: pointer; }
.heat button[aria-pressed="true"] { outline: 3px solid var(--ink); outline-offset: 1px; }
.heat .none { color: var(--ink2); font-size: 12px; }
button:focus-visible, .seg:focus-visible, summary:focus-visible { outline: 3px solid var(--link); outline-offset: 2px; }
.scale { display: flex; flex-wrap: wrap; gap: 4px; align-items: center; font-size: 13px; color: var(--ink2); margin: 0 0 10px; }
.scale span { padding: 3px 10px; border-radius: 4px; }
.code { font: 13px/1.5 ui-monospace, Consolas, monospace; } .code th, .code td { padding: 1px 8px; border: 0; vertical-align: top; }
.code thead th { font: 600 13px system-ui, sans-serif; padding-bottom: 6px; }
.code td:nth-child(4) { text-align: left; white-space: pre; } .code td:nth-child(5) { text-align: left; min-width: 260px; color: var(--ink2); font-size: 12px; }
.code td:nth-child(2) { border-radius: 3px; text-align: center; }
#tip { position: fixed; z-index: 5; pointer-events: none; background: var(--ink); color: var(--page); font-size: 13px; line-height: 1.4; padding: 7px 10px; border-radius: 6px; max-width: 300px; }
label { font-size: 14px; }
@media (max-width: 760px) { main { padding: 24px 16px 48px; } h1 { font-size: 27px; } .panels { grid-template-columns: 1fr; gap: 16px; } }
</style>
</head>
<body>
<main>
<nav><b>Post-quantum secure boot</b><a href="story.html">The story</a><a href="https://github.com/DarshanC27/pqc-secure-boot">The code</a><a href="https://darshanc27.github.io/post-quantum-lab/">All projects</a></nav>
<h1>Can one skipped instruction get bad firmware started?</h1>
<p class="lead">{{ANSWER}}</p>
<p>{{SAMPLE}}</p>
<p class="sub">An ML-DSA-44 bootloader for a Cortex-M4, run in an emulator. Each run has one fault: an instruction is skipped, or its result becomes zero. The bad image is different firmware with a borrowed signature. The full write-up is in <a href="https://github.com/DarshanC27/pqc-secure-boot/blob/main/REPORT.md">REPORT.md</a>.</p>

<h2>Protecting only the bootloader leaves the library's weak spots</h2>
<p class="sub">Faults that got the bad image started, out of every possible single fault in the start-up and decision code ({{EXACT}} runs over nine builds).</p>
<div class="box"><div class="legend" id="legend"></div><div class="panels" id="panels"></div>
<details><summary>Show as a table</summary>{{T_EXACT}}</details></div>

<h2>Where the weak spots are</h2>
<p class="sub">Accepted faults for each C function and build. Choose a cell to see the lines of C behind it. The signature library is one row: other people maintain that code, so the places in it are held back.</p>
<div class="box">
<div class="scale" id="scale"></div>
<p><label><input type="checkbox" id="all"> Also show functions where nothing was accepted</label></p>
<div class="scroll"><table class="heat" id="heat"></table></div>
<p class="note">A dash means that the function isn't in that part of that build. With -O2 and -Os, the compiler often merges small functions into larger ones.</p>
</div>
<div class="box" id="detail" aria-live="polite"></div>

<h2>Inside the signature calculation: a random sample</h2>
<p class="sub">The calculation runs for millions of instructions, so these faults were picked at random with a fixed seed. A zero here isn't proof. In the longest build, up to about {{HIDDEN}} weak instructions could exist without this sample noticing.</p>
<div class="box">{{T_SAMPLE}}</div>

<h2>What protection costs</h2>
<p class="sub">Extra code and instructions are compared with level 0 at the same compiler setting.</p>
<div class="box">{{T_COST}}</div>

<h2>Three mistakes that measuring found</h2>
<p><b>Falling into the launch code.</b> In the first run, {{R1}} faults in the start-up code of levels 1 and 2 still worked. Skipping one call ran straight on into the function that starts the image. A guard now sits in front of it.</p>
<p><b>A second check that wasn't one.</b> At -O2 and -Os the compiler turned the second check into "is it still the same as before?". With one value damaged and one instruction skipped, {{R2}} combinations still booted in the four affected builds. Now none do.</p>
<p><b>An old value on the stack.</b> Skipping the instruction that stores the library's answer left an old 0 in its place, and 0 means "valid". The variable now starts as "bad". {{AFTER}}</p>

<h2>Limits</h2>
<p>Skipping an instruction in an emulator is a model of a real fault. A real glitch can hit several instructions or change data. Only one fault happens in each start-up, and the attacker doesn't make special signatures, so these counts are a minimum.</p>
<p>{{SLOT}}</p>
<p>mldsa-native says that fault attacks are outside its goals, so its results here aren't a bug in that library.</p>
</main>
<div id="tip" hidden></div>
<script>
const D = {{DATA}};
const $ = id => document.getElementById(id), el = (tag, props = {}, ...kids) => { const e = Object.assign(document.createElement(tag), props); e.append(...kids); return e; };
const label = b => "Level " + b[5] + ", -" + b.slice(7);
const bin = n => n === 0 ? 0 : n <= 2 ? 1 : n <= 5 ? 2 : n <= 10 ? 3 : n <= 20 ? 4 : 5;
const paint = (e, n) => { const k = bin(n); e.style.background = `var(--h${k})`; e.style.color = `var(--t${k})`; return e; };
const tip = $("tip");
function tips(e, text) {
  const show = (x, y) => { tip.textContent = text; tip.hidden = false; const r = tip.getBoundingClientRect();
    tip.style.left = Math.max(8, Math.min(x + 12, innerWidth - r.width - 8)) + "px"; tip.style.top = Math.max(8, y - r.height - 12) + "px"; };
  e.addEventListener("pointermove", v => show(v.clientX, v.clientY));
  e.addEventListener("focus", () => { const r = e.getBoundingClientRect(); show(r.left, r.top); });
  for (const t of ["pointerleave", "blur"]) e.addEventListener(t, () => tip.hidden = true);
}
// Bars
D.areas.forEach((a, i) => $("legend").append(el("span", {}, Object.assign(el("i"), { style: `background:var(--s${i + 1})` }), a)));
const top_ = Math.max(1, ...D.builds.map(b => D.bars[b].reduce((x, y) => x + y)));
for (const o of ["O0", "O2", "Os"]) {
  const p = el("div", {}, el("h3", { textContent: "Compiled with -" + o }));
  for (const lv of [0, 1, 2]) {
    const v = D.bars[`level${lv}-${o}`], sum = v.reduce((x, y) => x + y), track = el("div", { className: "track" });
    v.forEach((n, i) => { if (!n) return;
      const s = el("button", { className: "seg", type: "button" }); s.style.cssText = `width:${84 * n / top_}%;background:var(--s${i + 1})`;
      const text = `Level ${lv}, -${o}, ${D.areas[i]}: ${n} accepted`; s.setAttribute("aria-label", text); tips(s, text); track.append(s); });
    track.append(el("b", { textContent: sum }));
    p.append(el("div", { className: "bar" }, el("span", { textContent: "Level " + lv }), track));
  }
  $("panels").append(p);
}
// Heat map
$("scale").append("Accepted faults: ", ...[[0, "0"], [1, "1–2"], [3, "3–5"], [6, "6–10"], [11, "11–20"], [21, "21 or more"]].map(([n, t]) => paint(el("span", { textContent: t }), n)));
const total = f => Object.values(D.heat[f]).reduce((s, x) => s + x.a, 0);
let chosen = null;
function drawHeat() {
  const t = $("heat"); t.textContent = "";
  const h1 = el("tr", {}, el("th")), h2 = el("tr", {}, el("th", { textContent: "C function", scope: "col" }));
  for (const lv of [0, 1, 2]) h1.append(el("th", { textContent: "Level " + lv, colSpan: 3, scope: "colgroup" }));
  D.builds.forEach((b, i) => h2.append(el("th", { textContent: "-" + b.slice(7), scope: "col", className: i % 3 ? "" : "gap" })));
  const body = el("tbody");
  const names = Object.keys(D.heat).filter(f => $("all").checked || total(f)).sort((a, b) => total(b) - total(a) || a.localeCompare(b));
  for (const f of names) {
    const r = el("tr", {}, el("th", { textContent: f, title: f, scope: "row" }));
    D.builds.forEach((b, i) => {
      const x = D.heat[f][b], c = el("td", { className: i % 3 ? "" : "gap" });
      if (!x) c.append(el("span", { className: "none", textContent: "–" }));
      else {
        const k = paint(el("button", { type: "button", textContent: x.a }), x.a);
        k.setAttribute("aria-label", `${f}, ${label(b)}: ${x.a} accepted of ${x.n}`);
        k.setAttribute("aria-pressed", String(chosen === f + b));
        tips(k, `${f}, ${label(b)}: ${x.a} accepted of ${x.n.toLocaleString("en-GB")} faults`);
        k.addEventListener("click", () => { chosen = f + b; t.querySelectorAll("button").forEach(q => q.setAttribute("aria-pressed", String(q === k))); lines(f, b); });
        c.append(k);
      }
      r.append(c);
    });
    body.append(r);
  }
  t.append(el("thead", {}, h1, h2), body);
}
function lines(f, b) {
  const x = D.heat[f][b], src = D.source[x.file] || {}, box = $("detail"); box.textContent = "";
  box.append(el("h3", { textContent: `${f}, ${label(b)}: ${x.a} accepted of ${x.n.toLocaleString("en-GB")} faults` }), el("p", { className: "note", textContent: x.file }));
  const nums = Object.keys(x.lines).map(Number).filter(Boolean);
  if (!nums.length) { box.append(el("p", { textContent: f.startsWith("signature library") ? "Only the total is shown. The places in it are held back, because other people maintain that code." : "The compiler gave no line numbers for this function." })); return; }
  const t = el("tbody"), lo = Math.min(...nums) - 2, hi = Math.max(...nums) + 2; let gap = false;
  for (let n = lo; n <= hi; n++) {
    if (!(n in src)) continue;
    const near = nums.some(m => Math.abs(m - n) <= 2), v = x.lines[n];
    if (!near) { if (!gap) t.append(el("tr", {}, el("td"), el("td"), el("td"), el("td", { textContent: "⋯" }), el("td"))); gap = true; continue; }
    gap = false;
    const hit = el("td", { textContent: v ? v[1] : "" }); if (v) paint(hit, v[1]);
    t.append(el("tr", {}, el("td", { textContent: n }), hit, el("td", { textContent: v ? v[0] : "" }), el("td", { textContent: src[n] }), el("td", { textContent: v ? v[2].join("; ") : "" })));
  }
  const head = el("tr"); for (const h of ["Line", "Accepted", "Tested", "C code", "Faults that worked"]) head.append(el("th", { textContent: h, scope: "col", style: h === "C code" || h[0] === "F" ? "text-align:left" : "" }));
  box.append(el("div", { className: "scroll" }, el("table", { className: "code" }, el("thead", {}, head), t)));
}
$("all").addEventListener("change", drawHeat);
const first = Object.keys(D.heat).filter(f => D.heat[f]["level1-O2"]).sort((a, b) => D.heat[b]["level1-O2"].a - D.heat[a]["level1-O2"].a).find(f => f === "memset") || Object.keys(D.heat)[0];
chosen = first + "level1-O2"; drawHeat(); lines(first, D.heat[first]["level1-O2"] ? "level1-O2" : Object.keys(D.heat[first])[0]);
</script>
</body>
</html>
"""
