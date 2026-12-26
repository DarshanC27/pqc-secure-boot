"""Is the fault harness itself right? These tests use small programs and the level 0 bootloader."""
import random, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import build
import campaign
from emu import ACCEPTED, CRASHED, HUNG, RAM, RAM_SIZE, REJECTED, Board, Program, load_images

PROGRAMS = ROOT / "tests/programs"
EVIL = load_images()[1][0][2]


def run_with_overwritten(target, board, step, code):
    """The independent method: really change the instruction in flash, let Unicorn run it, change it back.
    Inside an IT block the whole block runs with the changed instruction."""
    addr = target.trace[step]
    target.goto(board, target.outside_block(step))
    old = bytes(board.uc.mem_read(addr, len(code)))
    for new in (code, old):
        board.uc.mem_write(addr, new)
        board.uc.ctl_remove_cache(addr, addr + len(code))
        if new is code:
            board.run(1)


class SkipFault(unittest.TestCase):
    def compare_methods(self, target, steps):
        one, two = Board(target.p, target.slot), Board(target.p, target.slot)
        for step in steps:
            nop = b"\x00\xbf" if target.p.insns[target.trace[step]][0] == 2 else b"\xaf\xf3\x00\x80"
            target.goto(one, step)
            self.assertEqual(one.pc, target.trace[step], f"{target.name}: wrong place at step {step}")
            one.skip()
            run_with_overwritten(target, two, step, nop)
            self.assertEqual(one.save(), two.save(), f"{target.name} step {step}: state differs after the skip")
            self.assertEqual(one.finish(20000), two.finish(20000), f"{target.name} step {step}: outcome differs")
            if one.ended():
                self.assertEqual(one.save(), two.save(), f"{target.name} step {step}: final state differs")

    def test_conditional_blocks(self):
        for opt in ("O2",):
            build.build("test-skipfault", opt, [PROGRAMS / "it_blocks.c"])
            t = campaign.Target("test-skipfault", b"")
            self.assertTrue(any(i[3] for i in t.p.insns.values()), "no IT blocks were found")
            self.compare_methods(t, range(t.total))

    def test_stage1_every_step(self):
        for opt in build.OPTS:
            t = campaign.Target(f"stage1-{opt}", b"")
            self.compare_methods(t, range(t.total))

    def test_bootloader_decision_code(self):
        for name in ("level0-O2", "level0-Os", "level1-Os"):
            t = campaign.Target(name, EVIL)
            lo, _ = t.regions["decision"]
            self.compare_methods(t, sorted(random.Random(1).sample(range(lo, t.total), 250)))


class NoFault(unittest.TestCase):
    def test_stopping_and_going_on_changes_nothing(self):
        """A run that is stopped anywhere, saved, moved to another emulator and continued ends the same way."""
        for name in ("level0-O2", "level0-Os", "level2-O0"):
            t = campaign.Target(name, EVIL)
            straight, b = Board(t.p, EVIL), Board(t.p, EVIL)
            straight.run(0)
            for step in random.Random(2).sample(range(t.total), 40):
                t.goto(b, step)
                self.assertEqual(b.pc, t.trace[step], f"{name}: wrong place at step {step}")
                self.assertEqual(b.finish(t.limit), (REJECTED, ""))
                self.assertEqual(b.save(), straight.save(), f"{name}: stopping at step {step} changed the run")

    def test_every_step_of_the_block_program(self):
        """Stop at every instruction, inside conditional blocks too, and go on by hand."""
        build.build("test-nofault", "O2", [PROGRAMS / "it_blocks.c"])
        t = campaign.Target("test-nofault", b"")
        normal, b, inside = Board(t.p, b""), Board(t.p, b""), 0
        normal.run(0)
        for step in range(t.total):
            t.goto(b, step)
            self.assertEqual(b.pc, t.trace[step])
            inside += b.in_block(b.pc)
            b.leave_block()
            b.finish(1000)
            self.assertEqual(b.save(), normal.save(), f"step {step}")
        self.assertGreaterEqual(inside, 5)


class ZeroFault(unittest.TestCase):
    def test_register_is_zero_and_nothing_else_changes(self):
        t = campaign.Target("level0-O2", EVIL)
        a, b, tried = Board(t.p, EVIL), Board(t.p, EVIL), 0
        for step, kind, reg in t.sample("check", 200, "zero-test"):
            if kind != "zero":
                continue
            t.goto(a, step), t.goto(b, step)
            if a.in_block(a.pc):
                continue  # covered by the next test
            a.run(1), b.zero(reg)
            (ra, ma), (rb, mb) = a.save(), b.save()
            self.assertEqual(ma, mb)
            changed = [i for i in range(len(ra)) if ra[i] != rb[i]]
            self.assertLessEqual(len(changed), 1)
            self.assertTrue(all(rb[i] == 0 for i in changed))
            tried += 1
        self.assertGreater(tried, 150)


    def test_zero_inside_conditional_blocks(self):
        """Compare with really overwriting the instruction by "move 0 into the register"."""
        build.build("test-zerofault", "O2", [PROGRAMS / "it_blocks.c"])
        tried = 0
        for name, slot in (("test-zerofault", b""), ("level0-O2", EVIL), ("level0-Os", EVIL)):
            t = campaign.Target(name, slot)
            one, two = Board(t.p, slot), Board(t.p, slot)
            inside = [i for i in range(t.total) if t.p.insns[t.trace[i]][3] and len(t.p.insns[t.trace[i]][1]) == 1]
            for step in inside if len(inside) < 400 else random.Random(3).sample(inside, 400):
                size, (reg,), _, _ = t.p.insns[t.trace[step]]
                n = {"sb": 9, "sl": 10, "fp": 11, "ip": 12, "lr": 14, "sp": 13}.get(reg) or int(reg[1:])
                if size == 2 and n > 7:
                    continue
                code = bytes((0, 0x20 | n)) if size == 2 else b"\x4f\xf0" + bytes((0, n))
                t.goto(one, step)
                one.zero(reg)
                run_with_overwritten(t, two, step, code)
                self.assertEqual(one.save(), two.save(), f"{name} step {step}")
                tried += 1
        self.assertGreater(tried, 40)  # these programs contain 44 cases that can be written this way


class Classifier(unittest.TestCase):
    def test_every_ending(self):
        for case, want in ((0, (REJECTED, "")), (1, (CRASHED, "UC_ERR_WRITE_UNMAPPED")), (2, (HUNG, "")),
                           (3, (CRASHED, "jumped into the image slot")), (5, (ACCEPTED, ""))):
            build.build(f"test-end{case}", "O2", [PROGRAMS / "endings.c"], [f"-DCASE={case}"])
            self.assertEqual(Board(Program(f"test-end{case}"), EVIL).finish(5000), want)
        build.build("test-end4", "O2", [PROGRAMS / "endings.c"], ["-DCASE=4"])
        self.assertEqual(Board(Program("test-end4"), EVIL).finish(5000)[0], CRASHED)


class KnownWeakness(unittest.TestCase):
    def test_final_branch_of_level0(self):
        """The harness must be able to see a failure: skip the last conditional branch and the bad image starts."""
        for opt in build.OPTS:
            t = campaign.Target(f"level0-{opt}", EVIL)
            step = max(i for i in range(t.total - 40, t.total)
                       if t.p.symbol(t.trace[i]) == "boot_main" and t.p.insns[t.trace[i]][2].split()[0].split(".")[0]
                       in ("beq", "bne", "cbz", "cbnz"))
            self.assertEqual(campaign.one_fault(t, Board(t.p, EVIL), step, "skip", ""), (ACCEPTED, ""), opt)


class Repeatable(unittest.TestCase):
    def test_same_seed_same_results(self):
        t = campaign.Target("level0-Os", EVIL)
        first, again = ([row for part in campaign.run_faults(t, list(t.sample("check", 400, "again")), w) for row in part]
                        for w in (4, 3))
        self.assertEqual(first, again)
        self.assertNotEqual([f for f in t.sample("check", 400, "again")], [f for f in t.sample("check", 400, "other")])


if __name__ == "__main__":
    unittest.main(verbosity=2)
