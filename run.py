"""One command for the whole project (Windows, macOS or Linux; needs Python 3 and Docker).

  python run.py          everything: build, tests, all fault campaigns, report (about an hour)
  python run.py quick    the same with a tiny random sample, kept apart in results/work (about 12 minutes)
  python run.py report   only rebuild the report pages from the saved results
  python run.py tests    only the tests

Everything runs in one container with no network and a memory limit. Only making that
container (the first time) uses the internet.
"""
import ctypes, os, subprocess, sys, time
from pathlib import Path

ROOT = Path(__file__).resolve().parent
IMAGE = "pqclab-secure-boot:1"
RUNS = 20000  # random faults for each build and each of the two fault types
OWNER = ["--user", f"{os.getuid()}:{os.getgid()}"] if hasattr(os, "getuid") else []  # on Linux, results belong to you and not to root


def free_mb():
    if os.name == "nt":
        class Status(ctypes.Structure):
            _fields_ = [("size", ctypes.c_ulong), ("load", ctypes.c_ulong)] + [
                (n, ctypes.c_ulonglong) for n in ("total", "avail", "a", "b", "c", "d", "e")]
        s = Status()
        s.size = ctypes.sizeof(s)
        ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s))
        return s.avail // 2**20
    return os.sysconf("SC_AVPHYS_PAGES") * os.sysconf("SC_PAGE_SIZE") // 2**20 if hasattr(os, "sysconf") else 4000


def make_image():
    if subprocess.run(["docker", "image", "inspect", IMAGE], capture_output=True).returncode == 0:
        return
    print("Making the tool container (first time only)...")
    wheels, req = ROOT / "docker/wheels", ROOT / "docker/requirements.txt"
    # Downloaded here rather than in the container, so that antivirus programs which
    # inspect web traffic don't get in the way. Every file is checked against its hash.
    subprocess.run([sys.executable, "-m", "pip", "download", "-q", "--only-binary=:all:", "--require-hashes", "--no-deps",
                    *(x for p in ("manylinux2014_x86_64", "manylinux_2_28_x86_64") for x in ("--platform", p)),
                    "--python-version", "313", "--implementation", "cp", "--abi", "cp313", "--abi", "abi3", "--abi", "none",
                    "-d", str(wheels), "-r", str(req)], check=True)
    subprocess.run(["docker", "build", "-t", IMAGE, str(ROOT / "docker")], check=True)


def box(*cmd):
    """Run one command in the container: no network, limited memory and processors, low priority."""
    free = free_mb()
    limit = min(3000, max(900, free * 6 // 10))
    began = time.time()
    subprocess.run(["docker", "run", "--rm", "--name", f"pqclab-secure-boot-{os.getpid()}", "--network", "none",
                    "--memory", f"{limit}m", "--cpus", str(min(10, max(2, (os.cpu_count() or 4) - 4))), "--cap-drop", "ALL",
                    "--security-opt", "no-new-privileges", *OWNER, "-e", f"HOST_FREE_MB={free}", "-v", f"{ROOT}:/work", IMAGE,
                    "nice", "-n", "10", "python", *cmd], check=True)
    print(f"-- {' '.join(cmd)}: {time.time() - began:.0f} s\n", flush=True)


def everything(quick):
    extra = ["--db", "results/work/quick.sqlite"] if quick else []
    box("tools/sign.py")
    box("tools/build.py")
    box("tests/run_all.py", *(["results/work/tests.txt"] if quick else []))
    box("tools/campaign.py", "stage1", *extra)
    box("tools/campaign.py", "decision", *extra)
    box("tools/campaign.py", "speed", "--runs", "200", *extra)  # how fast is this computer?
    box("tools/campaign.py", "sample", "--runs", str(200 if quick else RUNS), *extra)
    report(quick)


def report(quick=False):
    box("tools/report.py", *(["--db", "results/work/quick.sqlite", "--out", "results/work"] if quick else []))


if __name__ == "__main__":
    what = sys.argv[1] if len(sys.argv) > 1 else "all"
    make_image()
    if what in ("all", "quick"):
        everything(what == "quick")
    elif what == "tests":
        box("tools/build.py")
        box("tests/run_all.py")
    elif what == "report":
        report()
    elif what in ("stage1", "decision", "sample", "speed"):
        box("tools/campaign.py", what, *sys.argv[2:])
    else:
        sys.exit(__doc__)
