"""With no faults: does every bootloader start the good image and refuse every altered one?"""
import multiprocessing as mp, sys, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "tools"))
import campaign, sign
from emu import ACCEPTED, MARKER, REJECTED, Board, Program, load_images

GOOD, ALTERED = load_images()


def try_images(name):
    p, bad = Program(name), []
    for label, _, data in ALTERED:
        b = Board(p, data)
        if b.finish(100_000_000) != (REJECTED, ""):
            bad.append(label)
    good = Board(p, GOOD).finish(100_000_000)
    ran = Board(p, GOOD, run_image=True)  # let the firmware really start and leave its marker
    ran.uc.emu_start(ran.pc | 1, 0, count=100_000_000)
    return name, bad, good, int.from_bytes(ran.uc.mem_read(MARKER, 4), "little")


class NoFaults(unittest.TestCase):
    def test_every_level_and_setting(self):
        self.assertGreaterEqual(len(ALTERED), 100)
        self.assertEqual(len({d for _, _, d in ALTERED}), len(ALTERED), "two altered images are the same")
        with mp.get_context("fork").Pool(min(6, campaign.worker_count())) as pool:
            for name, bad, good, marker in pool.imap_unordered(try_images, campaign.LEVELS):
                with self.subTest(name):
                    self.assertEqual(bad, [], "altered images that were not refused")
                    self.assertEqual(good, (ACCEPTED, ""))
                    self.assertEqual(marker, sign.GOOD_MARK, "the firmware did not run")
                    print(f"  {name}: good image started, {len(ALTERED)} altered images refused")

    def test_second_opinion(self):
        """OpenSSL, through Python's cryptography package, must agree about every image."""
        from cryptography.exceptions import InvalidSignature
        pub = sign.key("pqclab P01 TEST KEY - do not trust").public_key()
        size = len(GOOD) - sign.SIG
        pub.verify(GOOD[size:], GOOD[:size], sign.CONTEXT)
        for label, _, data in ALTERED:
            with self.assertRaises(InvalidSignature, msg=label):
                pub.verify(data[size:], data[:size], sign.CONTEXT)


if __name__ == "__main__":
    unittest.main(verbosity=2)
