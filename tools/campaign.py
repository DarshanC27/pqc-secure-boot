"""Run fault campaigns: one fault for each run, spread over up to 8 workers.

  python tools/campaign.py speed                    how fast is the emulator here?
  python tools/campaign.py stage1                   the 32-byte comparison
  python tools/campaign.py decision                 every instruction in the bootloader's decision code
  python tools/campaign.py sample --runs 100000     random sample of the signature check, for each fault type
"""
import argparse, hashlib, multiprocessing as mp, os, random, sys, time
from bisect import bisect_right
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db
from unicorn import UcError
from emu import CRASHED, RAM, RAM_SIZE, Board, Program, load_images

LEVELS = [f"level{lv}-{opt}" for lv in (0, 1, 2) for opt in ("O0", "O2", "Os")]
SEED = "pqclab-2026"
SNAPSHOTS = 256
WORKER_MB = 220  # measured: a worker stays below this


def worker_count(limit=8):
    """Choose the number of workers from the free memory."""
    free = []
    for line in Path("/proc/meminfo").read_text().splitlines():
        if line.startswith("MemAvailable"):
            free.append(int(line.split()[1]) // 1024)
    cg = Path("/sys/fs/cgroup/memory.max")
    if cg.exists() and cg.read_text().strip() != "max":
        used = int(Path("/sys/fs/cgroup/memory.current").read_text())
        free.append((int(cg.read_text()) - used) // 2**20)
    if os.environ.get("HOST_FREE_MB"):
        free.append(int(os.environ["HOST_FREE_MB"]) // 2)  # leave half of it for Windows
    return max(1, min(limit, os.cpu_count() or 1, (min(free) - 200) // WORKER_MB))


class Target:
    """A build plus everything the workers need: the normal run, its regions and its saved states."""

    def __init__(self, name, slot):
        self.name, self.slot, self.p = name, slot, Program(name)
        self.trace, self.normal = Board(self.p, slot).trace()
        self.total = len(self.trace)
        self.limit = 2 * self.total  # more instructions than this counts as "hung"
        self.regions = self._regions()
        self._save_states()

    def _save_states(self):
        """Save the whole state at regular points, so each test starts close to its fault."""
        board = Board(self.p, self.slot)
        self.starts, self.states, at = [0], [board.save()], 0
        for i in range(1, SNAPSHOTS):
            step = self.outside_block(i * self.total // SNAPSHOTS)
            if step > at:
                board.run(step - at)
                assert board.pc == self.trace[step], f"{self.name}: the emulator is not where it should be"
                self.starts.append(step)
                self.states.append(board.save())
                at = step

    def outside_block(self, step):
        """The nearest step at or before this one that isn't inside an IT block."""
        while step < self.total and self.p.insns[self.trace[step]][3]:
            step -= 1
        return step

    def _regions(self):
        """Split the normal run into three parts, by step number. The last step is the halt loop itself."""
        end = self.total + 1
        verify = self.p.symbols.get("mldsa_verify")
        if verify is None:
            return {"all": (0, end)}
        keccak = {a for a, frames in self.p.lines.items() if any("keccakf1600_permute" in f[0] for f in frames)}
        start = self.trace.index(verify)
        last = max(i for i in range(self.total - 1, start, -1) if self.trace[i] in keccak) if keccak else start
        return {"before": (0, start), "check": (start, last + 1), "decision": (last + 1, end)}

    def address(self, step):
        """Address of the instruction at a step. One step past the trace is the end point that was reached."""
        return self.trace[step] if step < self.total else (self.p.halt if self.normal == "rejected" else self.p.launch)

    def goto(self, board, step):
        """Put the board just before the instruction at this step."""
        stop = self.outside_block(step)
        i = bisect_right(self.starts, stop) - 1
        board.load(self.states[i])
        if stop > self.starts[i]:
            board.run(stop - self.starts[i])
        if stop < step:
            board.enter_block(self.trace[step])

    def faults(self, region):
        """Every possible fault in a region."""
        for step in range(*self.regions[region]):
            yield step, "skip", ""
            for reg in self.p.insns[self.address(step)][1]:
                yield step, "zero", reg

    def sample(self, region, runs, seed):
        """A random sample: pick executed instructions evenly, `runs` for each fault type."""
        lo, hi = self.regions[region]
        rng = random.Random(f"{seed}/{region}/skip")
        for step in rng.sample(range(lo, hi), min(runs, hi - lo)):
            yield step, "skip", ""
        rng, used = random.Random(f"{seed}/{region}/zero"), set()
        while len(used) < min(runs, (hi - lo) // 3):
            step = rng.randrange(lo, hi)
            regs = self.p.insns[self.address(step)][1]
            if regs and step not in used:
                used.add(step)
                yield step, "zero", rng.choice(regs)


def one_fault(target, board, step, kind, reg):
    """Do one run with one fault."""
    target.goto(board, step)
    try:
        board.skip() if kind == "skip" else board.zero(reg)
    except UcError as e:
        return CRASHED, board.crash_reason(e)
    return board.finish(target.limit - step)


_target = _board = None


def _start(target):
    global _target, _board
    _target, _board = target, Board(target.p, target.slot)


def _work(chunk):
    return [(step, kind, reg, one_fault(_target, _board, step, kind, reg)) for step, kind, reg in chunk]


def run_faults(target, faults, workers):
    faults = sorted(faults)
    size = max(1, min(500, len(faults) // (workers * 4) + 1))
    chunks = [faults[i:i + size] for i in range(0, len(faults), size)]
    if workers == 1:
        _start(target)
        yield from map(_work, chunks)
        return
    with mp.get_context("fork").Pool(workers, _start, (target,)) as pool:
        yield from pool.imap(_work, chunks)


def record_build(con, target, good):
    p, b = target.p, Board(target.p, good)
    trace, outcome = b.trace()
    assert outcome == "accepted", f"{target.name}: the good image did not start"
    ram = bytes(b.uc.mem_read(RAM, RAM_SIZE))
    first_used = next((i for i in range(0x1000, RAM_SIZE) if ram[i]), RAM_SIZE)
    level = int(target.name[5]) if target.name.startswith("level") else None
    code = hashlib.sha256(p.code).hexdigest()
    old = con.execute("SELECT code_sha256 FROM builds WHERE name=?", (target.name,)).fetchone()
    if old and old[0] != code:  # the program changed, so its earlier results no longer apply
        con.execute("DELETE FROM runs WHERE campaign IN (SELECT id FROM campaigns WHERE build=?)", (target.name,))
        con.execute("DELETE FROM campaigns WHERE build=?", (target.name,))
    con.execute("INSERT OR REPLACE INTO builds VALUES(?,?,?,?,?,?,?,?,?,?)", (
        target.name, level, target.name.split("-")[1], code, len(p.code), len(trace), target.total,
        RAM_SIZE - first_used, target.regions.get("check", (0, 0))[0], target.regions.get("decision", (0, 0))[0]))
    con.execute("DELETE FROM sites WHERE build=?", (target.name,))
    con.executemany("INSERT INTO sites VALUES(?,?,?,?,?,?,?)", (
        (target.name, a, i[2], *p.where(a), p.symbol(a)) for a, i in p.insns.items()))
    con.commit()


def campaign(con, target, region, faults, mode, seed, workers):
    faults = list(faults)
    lo, hi = target.regions[region]
    old = con.execute("SELECT id FROM campaigns WHERE build=? AND region=?", (target.name, region)).fetchone()
    if old:
        con.execute("DELETE FROM runs WHERE campaign=?", old)
        con.execute("DELETE FROM campaigns WHERE id=?", old)
    cid = con.execute("INSERT INTO campaigns(build,region,mode,seed,population,workers,step_limit) VALUES(?,?,?,?,?,?,?)",
                      (target.name, region, mode, seed, hi - lo, workers, target.limit)).lastrowid
    began, runs, digest, counts = time.time(), 0, hashlib.sha256(), {}
    for part in run_faults(target, faults, workers):
        rows = [(cid, s, k, r, target.address(s), *o) for s, k, r, o in part]
        con.executemany("INSERT INTO runs VALUES(?,?,?,?,?,?,?)", rows)
        runs += len(rows)
        for row in rows:
            digest.update(repr(row[1:]).encode())
            counts[row[5]] = counts.get(row[5], 0) + 1
    took = time.time() - began
    con.execute("UPDATE campaigns SET runs=?, seconds=?, digest=? WHERE id=?",
                (runs, took, digest.hexdigest(), cid))
    con.commit()
    print(f"{target.name:10} {region:8} {mode:10} {runs:7} runs {took:7.1f} s  " +
          "  ".join(f"{k} {v}" for k, v in sorted(counts.items())), flush=True)
    return counts


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=["speed", "stage1", "decision", "sample"])
    ap.add_argument("--runs", type=int, default=2000)
    ap.add_argument("--seed", default=SEED)
    ap.add_argument("--builds", nargs="*", default=LEVELS)
    ap.add_argument("--db", type=Path, default=db.PATH)
    a = ap.parse_args()
    good, altered = load_images()
    evil, workers, con = altered[0][2], worker_count(), db.connect(a.db)
    print(f"{workers} workers", flush=True)
    if a.what == "stage1":
        for opt in ("O0", "O2", "Os"):
            t = Target(f"stage1-{opt}", b"")
            record_stage1(con, t)
            campaign(con, t, "all", t.faults("all"), "exhaustive", "", workers)
        return
    for name in a.builds:
        if a.what == "sample" and already_done(con, name, a):
            print(f"{name:10} check    already in the store, skipping (delete the campaign to run it again)", flush=True)
            continue
        t = Target(name, evil)
        assert t.normal == "rejected", f"{name}: the altered image was not refused"
        if a.what == "speed":
            faults = list(t.sample("check", a.runs, a.seed))
            began = time.time()
            n = sum(len(part) for part in run_faults(t, faults, workers))
            took = time.time() - began
            con.execute("INSERT OR REPLACE INTO meta VALUES(?,?)", (f"speed {name}", f"{n / took:.0f}"))
            con.commit()
            print(f"{name:10} {t.total} instructions in a normal run, {n / took:.0f} faults a second", flush=True)
            continue
        record_build(con, t, good)
        if a.what == "decision":
            for region in ("before", "decision"):
                campaign(con, t, region, t.faults(region), "exhaustive", "", workers)
        else:
            campaign(con, t, "check", t.sample("check", a.runs, a.seed), "sample", a.seed, workers)


def already_done(con, name, a):
    """A finished sample of the same program, with the same seed and size, doesn't need to run again."""
    code = hashlib.sha256((Path(__file__).resolve().parent.parent / "build" / name / "boot.bin").read_bytes()).hexdigest()
    return con.execute("SELECT 1 FROM campaigns c JOIN builds b ON b.name=c.build WHERE c.build=? AND c.region='check' "
                       "AND c.seed=? AND c.runs=? AND b.code_sha256=?", (name, a.seed, 2 * a.runs, code)).fetchone()


def record_stage1(con, t):
    con.execute("INSERT OR REPLACE INTO builds VALUES(?,?,?,?,?,?,?,?,?,?)", (
        t.name, None, t.name.split("-")[1], hashlib.sha256(t.p.code).hexdigest(), len(t.p.code), None, t.total, None, 0, 0))
    con.execute("DELETE FROM sites WHERE build=?", (t.name,))
    con.executemany("INSERT INTO sites VALUES(?,?,?,?,?,?,?)", (
        (t.name, a, i[2], *t.p.where(a), t.p.symbol(a)) for a, i in t.p.insns.items()))
    con.commit()


if __name__ == "__main__":
    main()
