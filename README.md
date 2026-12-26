# Post-quantum secure boot, tested one fault at a time

A small bootloader checks an ML-DSA-44 signature before it starts an image. A test program breaks one instruction at a time, in an emulator, and counts how often a bad image still gets started.

![How one fault test runs, from the compiler to the heat map](docs/architecture.svg)

**[Results](https://darshanc27.github.io/post-quantum-lab/pqc-secure-boot/results.html)** · **[The picture story](https://darshanc27.github.io/post-quantum-lab/pqc-secure-boot/story.html)** · **[Report](REPORT.md)**

## What it found

- With no protection, 70, 23 and 20 single faults got the bad firmware started (built with -O0, -O2 and -Os).
- Protecting only the bootloader's own code left 62, 20 and 19. The signature library underneath decides the rest.
- Checking the end of the signature calculation again, in two different ways, brought it to zero in all three builds. At -O2 that costs 520 bytes of code and 0.022% more instructions.
- 360,000 runs with random faults inside the signature calculation found none that worked. That is a sample and not a proof.

## Run it

You need Docker and Python 3.

| Command | What it does |
|---|---|
| `python run.py` | Everything: builds, tests, every fault campaign and the pages (about an hour) |
| `python run.py quick` | The same with a tiny random sample, kept apart in `results/work` (about 12 minutes on a laptop with little free memory, less with more) |
| `python run.py tests` | Only the tests |
| `python run.py report` | Only rebuild the pages from your own saved runs |

Everything runs in one container with no network and a memory limit. Only making that container, the first time, uses the internet.

## How it works

1. The ARM compiler builds the bootloader at three levels of protection, each with -O0, -O2 and -Os.
2. The signer makes one good image and 121 altered ones.
3. The real Cortex-M4 machine code is loaded into the Unicorn emulator. Snapshots make each run quick.
4. The fault model skips one instruction, or sets one result to zero.
5. The run ends: image started, refused, crashed or hung.
6. Every run is saved with the C function and line behind it.
7. A heat map shows where faults work.
8. The weak spots are fixed, and everything runs again.

| Level | Protections |
|---|---|
| 0 | None: check once, then branch |
| 1 | Bootloader code only: unusual constants for results, every decision made twice, halting as the default, a step counter |
| 2 | Level 1, plus the final hash comparison done twice more in different ways, each leaving proof that its loop finished |

## Tests

`python run.py tests` checks the harness as well as the bootloader. The good image must start and all 121 altered ones must be refused in all nine builds, with OpenSSL as a second opinion. A fault that is known to work must be found. Skipping an instruction must equal overwriting it with "do nothing". Each protection must hold on its own, with one protected value damaged. The last output is in [results/tests.txt](results/tests.txt).

## Limits

- Skipping an instruction in an emulator is a model of a real fault. No real board was used.
- Only one fault happens in each start-up. Two well-timed faults were not tried and could beat level 2.
- The zeros belong to these exact builds. Another compiler version can undo a protection.
- mldsa-native says that fault attacks are outside its goals, so its results here are not a bug in that library. Only totals are given for it: function names and lines are held back, because other people maintain that code.

## Layout

| Path | Contents |
|---|---|
| [boot/](boot) | The bootloader in C, and the small patch that level 2 adds to the signature check |
| [firmware/](firmware) | The test firmware and the signed images |
| [tools/](tools) | Signer, build script, emulator harness, campaigns and page makers |
| [tests/](tests) | The checks on the harness, the bootloader and its protections |
| [results/](results) | Test output, the counts behind every table ([summary.json](results/summary.json)) and the counts from earlier versions |
| [third_party/](third_party) | mldsa-native 2.1.0, unchanged, with its licences |
| [docker/](docker) | The tool container |

The raw store with one row for each of the 588,110 runs is not in the repository. `python run.py` makes it again in `results/results.sqlite`.

The signing key is a test key that anyone can rebuild from a fixed text in `tools/sign.py`. Never use it for anything real.

## Standards and credits

[FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) (ML-DSA). [mldsa-native](https://github.com/pq-code-package/mldsa-native) checks the signature. The idea comes from [Fault Attacks on ECC Signature Verification, CHES 2025](https://artifacts.iacr.org/tches/2025/a42/), which found the same gap in bootloaders that use elliptic-curve signatures, and from [Bauer and De Santis](https://eprint.iacr.org/2025/2029) on faults in Dilithium and Falcon verification. Built with [Unicorn](https://www.unicorn-engine.org/) and [Capstone](https://www.capstone-engine.org/).

## Licence

[MIT](LICENSE) for this project's own code. mldsa-native keeps its own licence, in `third_party/`.
