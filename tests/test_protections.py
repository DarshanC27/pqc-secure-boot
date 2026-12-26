"""Did the compiler keep every protection? Checked in the finished machine code, not in the C.

Start with the GOOD image, which would normally boot. Just before the decision, damage one
protected value in memory, as if that part of the check had failed. The device must refuse.
It must still refuse when any single later instruction is skipped too, because each value
is checked twice. If the compiler had dropped or weakened a check, one of these would boot."""
import re, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import campaign
from emu import ACCEPTED, RAM, RAM_SIZE, Board, load_images

GOOD = load_images()[0]
C = {m[1]: int(m[2], 16) for m in re.finditer(r"#define (\w+) (0x[0-9A-F]+)u", (ROOT / "boot/hardening.h").read_text())}
STEPS_DONE = sum(C[k] for k in ("STEPS_START", "STEP_LAYOUT", "STEP_VERIFY", "STEP_FIRST", "STEP_SECOND")) & 0xFFFFFFFF


def words(board, value):
    ram, want = bytes(board.uc.mem_read(RAM, RAM_SIZE)), value.to_bytes(4, "little")
    return [RAM + i for i in range(0, RAM_SIZE, 4) if ram[i:i + 4] == want]


class Protections(unittest.TestCase):
    def check(self, name):
        t = campaign.Target(name, GOOD)
        self.assertEqual(t.normal, ACCEPTED)
        # The decision starts when the step counter has just reached its final value.
        b, start = Board(t.p, GOOD), None
        for step in range(t.total - 200, t.total):
            t.goto(b, step)
            if words(b, STEPS_DONE):
                start = step
                break
        self.assertIsNotNone(start, f"{name}: the step counter is missing")
        at = {"step counter": words(b, STEPS_DONE)}
        stack = [a for a in words(b, C["V_GOOD"]) if a > RAM + 0x1000]
        # The layout verdict is used up by now, and old copies can lie on the stack. Neither matters,
        # so keep the words that change the outcome: there must be exactly two.
        verdicts = []
        for a in stack:
            t.goto(b, start)
            b.uc.mem_write(a, C["V_BAD"].to_bytes(4, "little"))
            if b.finish(10_000)[0] != ACCEPTED:
                verdicts.append([a])
        self.assertEqual(len(verdicts), 2, f"{name}: both verdicts must be checked")
        at["first verdict"], at["second verdict"] = verdicts
        if name.startswith("level2"):
            at["proof A"] = [t.p.symbols["pqclab_proof_a"]] if "pqclab_proof_a" in t.p.symbols else []
            at["proof B"] = [t.p.symbols["pqclab_proof_b"]] if "pqclab_proof_b" in t.p.symbols else []
        weak = []
        for label, where in at.items():
            self.assertEqual(len(where), 1, f"{name}: {label} was not found")
            for value in (0, 1, C["V_BAD"]):
                for step in [None, *range(start, t.total)]:
                    t.goto(b, start)
                    b.uc.mem_write(where[0], value.to_bytes(4, "little"))
                    if step is not None:
                        # Walk on to the instruction to skip, on whatever path the program now takes.
                        for _ in range(step - start):
                            if b.ended() is None:
                                b.run(1)
                        if b.ended() is None:
                            b.skip()
                    if b.finish(10_000)[0] == ACCEPTED:
                        weak.append(f"{label} = {value:#x}, skipping {t.p.insns[t.trace[step]][2] if step is not None else 'nothing'}")
        self.assertEqual(weak, [], f"{name}: the bad value got through")


for _name in campaign.LEVELS[3:]:
    setattr(Protections, "test_" + _name.replace("-", "_"), lambda self, n=_name: self.check(n))

if __name__ == "__main__":
    unittest.main(verbosity=2)
