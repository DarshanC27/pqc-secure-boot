# Can one skipped instruction get bad firmware started?

A post-quantum secure bootloader (ML-DSA-44, Cortex-M4 code) tested against single faults in an emulator, then hardened.

## The question

How many single-instruction faults make the bootloader accept an image it should reject, and how much does each layer of protection reduce that number, at what cost in code size and instructions?

## The short answer

With no protections, 70, 23 and 20 single faults got the bad firmware started (built with -O0, -O2 and -Os). Protecting only the bootloader's own code left 62, 20 and 19. Protecting the end of the signature check as well brought it to zero in all three builds. Compared with no protection, level 2 adds 872, 520 and 496 bytes of code and 1492, 527 and 514 instructions (-O0, -O2, -Os). For -O2 that is 0.022% more instructions.

360,000 runs with random faults inside the signature calculation itself (120,000 different faults, tried at each of the three levels) found none that worked. That doesn't prove there are none: for each build and fault type the true rate is probably below 3 in 20,000.

So hardening the bootloader alone barely helps when the signature library underneath is not hardened. [Fault Attacks on ECC Signature Verification, CHES 2025](https://artifacts.iacr.org/tches/2025/a42/) pointed to the same gap in bootloaders that use elliptic-curve signatures. Here it is measured with ML-DSA.

## What was built

- **A signer** (`tools/sign.py`) that makes one good image and 121 altered ones.
- **A bootloader** (`boot/`) for a Cortex-M4 that uses [mldsa-native](https://github.com/pq-code-package/mldsa-native) 2.1.0 to check the signature, then starts the image or halts.
- **Three versions of it:**

| Level | Protections |
|---|---|
| 0 | None: check once, then branch |
| 1 | Bootloader code only: unusual constants for results, every decision made twice, halting as the default, a step counter |
| 2 | Level 1, plus the final hash comparison done twice more in different ways, each leaving proof that its loop finished |

- **A fault harness** (`tools/emu.py`, `tools/campaign.py`) that runs the real machine code in the Unicorn emulator, applies one fault, and records what happened.

"The check done twice" at level 1 means that the *decision* about the library's answer is made twice. The signature calculation itself runs once, as in most bootloaders. Running the whole calculation twice would be a different protection. It would roughly double the start-up time, because the calculation is 99.7% of the instructions (level 0, -O2). It is listed under next steps.

## How it was measured

**Two fault types.** Either one instruction is skipped, or one register that an instruction has just written becomes zero. For the random sample, the instruction is picked first, then one of the registers it writes.

**One image.** The bad image is different firmware carrying the good image's signature. "Accepted" means that execution reached the first instruction of `launch_image`.

**Two campaigns.**
1. *Every instruction* before the signature check, and every instruction from the last hash calculation to the final jump: 225,979 runs over nine builds.
2. *A random sample* of the signature calculation in between: 360,000 runs in 57 minutes with up to 8 workers, 20,000 for each build and fault type.

The sample size came from the emulator's speed on this laptop: between 47 (level2-O0) and 297 (level0-Os) faults a second, so 20,000 for each build and fault type fits in about an hour.

A run that needs more than twice the normal number of instructions counts as hung.

## Results

### Warm-up: a 32-byte comparison

Before the bootloader, the harness was tried on a small routine (`boot/compare32.c`) that compares 32 bytes and starts the image if they match. Every possible fault was tested with bytes that don't match.

| Compiled with | Faults tested | Wrongly accepted | Refused | Crashed | Hung |
|---|---|---|---|---|---|
| -O0 | 1,248 | 12 | 954 | 282 | 0 |
| -O2 | 444 | 8 | 346 | 79 | 11 |
| -Os | 439 | 8 | 347 | 81 | 3 |

### Every instruction in the start-up and decision code

| Build | Faults tested | Wrongly accepted | …in bootloader code | …in the signature library | …in memset | Refused | Crashed | Hung |
|---|---|---|---|---|---|---|---|---|
| Level 0, -O0 | 51,445 | 70 | 8 | 62 | 0 | 32,513 | 18,861 | 1 |
| Level 0, -O2 | 10,968 | 23 | 3 | 10 | 10 | 8,138 | 2,807 | 0 |
| Level 0, -Os | 11,389 | 20 | 1 | 9 | 10 | 8,449 | 2,920 | 0 |
| Level 1, -O0 | 51,549 | 62 | 0 | 61 | 1 | 32,614 | 18,872 | 1 |
| Level 1, -O2 | 11,057 | 20 | 0 | 10 | 10 | 8,227 | 2,810 | 0 |
| Level 1, -Os | 11,479 | 19 | 0 | 9 | 10 | 8,538 | 2,922 | 0 |
| Level 2, -O0 | 54,006 | 0 | 0 | 0 | 0 | 34,561 | 19,444 | 1 |
| Level 2, -O2 | 11,847 | 0 | 0 | 0 | 0 | 8,907 | 2,940 | 0 |
| Level 2, -Os | 12,239 | 0 | 0 | 0 | 0 | 9,209 | 3,030 | 0 |

At level 1, everything that still works is outside the bootloader's own code. Where exactly it is inside the signature library is held back here, because other people maintain that code. `memset` is this project's own small copy (`boot/libc_min.c`). It shows up at -O2 and -Os because it is called while an answer waits in a register, and it hands that register back. At -O0, a skipped instruction can make `memset` use an old address, so it wipes the answer itself, and 0 means "valid" (measured in `results/memset-case.txt`). In the bootloader's own code, nothing is left at level 1.

### A random sample of the signature calculation

| Build | Fault type | Random faults | Wrongly accepted | True rate (95% limit) | Refused | Crashed | Hung |
|---|---|---|---|---|---|---|---|
| Level 0, -O0 | skip | 20,000 | 0 | below 0.015% | 16,269 | 3,731 | 0 |
| Level 0, -O0 | result = 0 | 20,000 | 0 | below 0.015% | 14,564 | 5,436 | 0 |
| Level 0, -O2 | skip | 20,000 | 0 | below 0.015% | 19,895 | 103 | 2 |
| Level 0, -O2 | result = 0 | 20,000 | 0 | below 0.015% | 19,084 | 912 | 4 |
| Level 0, -Os | skip | 20,000 | 0 | below 0.015% | 19,688 | 311 | 1 |
| Level 0, -Os | result = 0 | 20,000 | 0 | below 0.015% | 18,963 | 1,035 | 2 |
| Level 1, -O0 | skip | 20,000 | 0 | below 0.015% | 16,269 | 3,731 | 0 |
| Level 1, -O0 | result = 0 | 20,000 | 0 | below 0.015% | 14,564 | 5,436 | 0 |
| Level 1, -O2 | skip | 20,000 | 0 | below 0.015% | 19,879 | 119 | 2 |
| Level 1, -O2 | result = 0 | 20,000 | 0 | below 0.015% | 19,084 | 912 | 4 |
| Level 1, -Os | skip | 20,000 | 0 | below 0.015% | 19,693 | 306 | 1 |
| Level 1, -Os | result = 0 | 20,000 | 0 | below 0.015% | 18,963 | 1,035 | 2 |
| Level 2, -O0 | skip | 20,000 | 0 | below 0.015% | 16,271 | 3,729 | 0 |
| Level 2, -O0 | result = 0 | 20,000 | 0 | below 0.015% | 14,564 | 5,436 | 0 |
| Level 2, -O2 | skip | 20,000 | 0 | below 0.015% | 19,895 | 103 | 2 |
| Level 2, -O2 | result = 0 | 20,000 | 0 | below 0.015% | 19,084 | 912 | 4 |
| Level 2, -Os | skip | 20,000 | 0 | below 0.015% | 19,685 | 314 | 1 |
| Level 2, -Os | result = 0 | 20,000 | 0 | below 0.015% | 18,963 | 1,035 | 2 |

The seed picks the same positions at all three levels, because the calculation itself is the same code. That makes the levels easy to compare, but these are 120,000 different faults, each tried three times, and not 360,000 independent ones.

No sampled fault was accepted. Read the zeros with care: the limit is a rate, and the calculation is millions of instructions long. In the longest build, up to about 1,300 weak instructions could still be there without this sample noticing.

### What protection costs

| Build | Code size (bytes) | Extra code | Instructions in a normal start | Extra instructions | Stack used (bytes) |
|---|---|---|---|---|---|
| Level 0, -O0 | 25,296 | – | 8,508,737 | – | 14,112 |
| Level 0, -O2 | 11,648 | – | 2,345,815 | – | 11,412 |
| Level 0, -Os | 9,856 | – | 2,121,219 | – | 11,368 |
| Level 1, -O0 | 25,688 | +392 (+1.5%) | 8,508,842 | +105 (+0.001%) | 14,168 |
| Level 1, -O2 | 11,928 | +280 (+2.4%) | 2,345,899 | +84 (+0.004%) | 11,436 |
| Level 1, -Os | 10,128 | +272 (+2.8%) | 2,121,302 | +83 (+0.004%) | 11,392 |
| Level 2, -O0 | 26,168 | +872 (+3.4%) | 8,510,229 | +1492 (+0.018%) | 14,184 |
| Level 2, -O2 | 12,168 | +520 (+4.5%) | 2,346,342 | +527 (+0.022%) | 11,444 |
| Level 2, -Os | 10,352 | +496 (+5.0%) | 2,121,733 | +514 (+0.024%) | 11,400 |

## What it took to get level 2 right

The first version was not good enough. Three problems were found by measuring, not by reading the C code.

1. **Falling into the launch code.** In the first run, 6 faults in the start-up code of levels 1 and 2 still worked (level1-O0: 1, level1-O2: 1, level2-O0: 1, level2-O2: 1 and level2-Os: 2). Skipping the call to `boot_main` ran straight on into `launch_image`, because the linker had put it next. At -Os, skipping a branch in the loop that clears memory did the same. Levels 1 and 2 now have a stop after that call and a guard in front of `launch_image`. The first-run numbers are kept in `results/round1.json`.
2. **The compiler weakened the second check.** The machine code still had two checks, but at -O2 and -Os the second one compared a value with its own earlier copy. `tests/test_protections.py` damages one protected value and skips one instruction. Before the fix, this many combinations still booted: level1-O0: 0, level1-O2: 6, level1-Os: 6, level2-O0: 0, level2-O2: 19 and level2-Os: 20. Now none do. Each check builds its own constant in a way the compiler can't see through. The numbers are kept in `results/round2.json`.
3. **An old value on the stack.** At level 1 with -O0, skipping the one instruction that stores the library's answer left whatever was on the stack before. That happened to be 0, which means "valid". The variable now starts as "bad", and that fault no longer works. The total for that build is still 62, though. The edit moved variables on the stack, and a different fault, in memset, started to work. The earlier result is kept in `results/round3.json`.

The main campaign could not see the second problem, because other checks had already refused the image. That is a reason to test each protection separately.

## How far to trust the harness

- With no faults, all nine builds start the good image and refuse all 121 altered ones. OpenSSL gives the same verdict on every image.
- Skipping the final branch at level 0 is wrongly accepted, so the harness can see a failure.
- The skip fault was compared with really overwriting the instruction with a "do nothing" instruction. Both gave the same state and outcome. This caught a real mistake: Unicorn does not stop inside a conditional (IT) block, so faults there first landed one block too late. The harness now steps through those blocks itself.
- Stopping a run anywhere and continuing it changes nothing.
- The same random seed gives the same results, with different numbers of workers.

The full output is in `results/tests.txt`.

## Limits

- **Skipping an instruction in an emulator is a model of a real fault.** A real glitch can hit several instructions, turn one into another, or change data. There is no clock, pipeline or power supply here.
- **Only one fault for each start-up.** Two well-timed faults were not tried, and could well beat level 2: its extra checks are there to catch a single one.
- **The flags are never faulted directly,** only registers and skipped instructions.
- **The attacker here is simple.** They borrow a real signature. [Bauer and De Santis, fault attacks on Dilithium and Falcon verification](https://eprint.iacr.org/2025/2029) show that a signature made to fit one particular fault can do better. So these counts are a minimum, above all inside the signature calculation.
- **Wild jumps.** In 37 runs, a damaged address made the processor jump into the image without passing the check. The emulated board doesn't let code run from there before the image is accepted, so these count as crashes. In all of them the address was not valid for this kind of processor anyway. A real product should set its memory protection unit the same way.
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
| ML-DSA standard | [FIPS 204, the ML-DSA standard](https://csrc.nist.gov/pubs/fips/204/final), August 2024. NIST's list of possible corrections (31 July 2026) fixes wording, symbols and a few numbers, and says that it adds no technical requirements. The closest one to this project is the order of the two inputs to the final hash, and the library already uses the corrected order. |
| Signature library | mldsa-native 2.1.0 (November 2026), portable C, ML-DSA-44, low-memory setting |
| Compiler | arm-none-eabi-gcc 14.2.1 in Debian 13 |
| Emulator and disassembler | Unicorn 2.1.4, Capstone 5.0.9 |
| Signer | Python 3.13, cryptography 51.0.1 |

Exact file hashes are in `docker/requirements.txt` and `third_party/README.md`.
