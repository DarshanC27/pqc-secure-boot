"""Turn the results store into results.html, REPORT.md and story.html.
Nothing is typed in by hand: every number below is read from the store or from the saved round files.

Where the weak spots are inside the signature library is held back: other people maintain that code. The public page
shows the library as one row, and the full heat map goes to private-reports/, which git ignores."""
import argparse, html, json, math, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import db, report_text, story
from report_text import AREAS, BUILDS, LEVELS, OPTS

ROOT = Path(__file__).resolve().parent.parent
OUT = ("accepted", "rejected", "crashed", "hung")
LIBRARY = "signature library, all"


def area(file):
    if file.startswith("boot/libc_min"):
        return "help"
    return "boot" if file.startswith("boot/") else "lib"  # the level 2 comparison sits in boot/ and is counted there


def upper95(hits, n):
    """95% upper limit for a rate: 3/n for zero hits, otherwise the exact (Clopper-Pearson) one-sided limit."""
    if hits == 0:
        return 3 / n
    lo, hi = hits / n, 1.0
    for _ in range(60):  # find the rate p at which seeing this few hits has a 5% chance
        p = (lo + hi) / 2
        term = total = math.exp(n * math.log1p(-p))
        for k in range(hits):
            term *= (n - k) / (k + 1) * p / (1 - p)
            total += term
        lo, hi = (p, hi) if total > 0.05 else (lo, p)
    return hi


def load(con):
    q = lambda sql, *a: con.execute(sql, a).fetchall()
    data = {"builds": {}, "exact": {}, "sample": {}, "heat": {}, "stage1": {}}
    cols = ("code", "good", "altered", "stack", "check", "decision")
    for r in q("SELECT name, code_bytes, steps_good, steps_altered, stack_bytes, check_starts, decision_starts FROM builds"):
        data["builds"][r[0]] = dict(zip(cols, r[1:]))
    for b in BUILDS:
        data["exact"][b] = dict(runs=0, area={k: 0 for k in AREAS}, kind={"skip": 0, "zero": 0}, **{o: 0 for o in OUT})
    for b, file, kind, outcome, n in q("SELECT build, file, kind, outcome, count(*) FROM results WHERE region IN "
                                       "('before','decision') GROUP BY 1,2,3,4"):
        e = data["exact"][b]
        e["runs"] += n
        e[outcome] += n
        if outcome == "accepted":
            e["area"][area(file)] += n
            e["kind"][kind] += n
    for b, kind, outcome, n in q("SELECT build, kind, outcome, count(*) FROM results WHERE region='check' GROUP BY 1,2,3"):
        s = data["sample"].setdefault(b, {}).setdefault(kind, {o: 0 for o in OUT})
        s[outcome] += n
    for b, outcome, n in q("SELECT c.build, outcome, count(*) FROM runs JOIN campaigns c ON c.id=campaign WHERE region='all' GROUP BY 1,2"):
        data["stage1"].setdefault(b, {})[outcome] = n
    for b, func, file, line, insn, kind, reg, address, region, outcome, n in q(
            "SELECT build, func, file, line, insn, kind, reg, address, region, outcome, count(*) FROM results "
            "WHERE build LIKE 'level%' AND (region IN ('before','decision') OR outcome='accepted') GROUP BY 1,2,3,4,5,6,7,8,9,10"):
        f = data["heat"].setdefault(func, {}).setdefault(b, dict(file=file, n=0, a=0, lines={}))
        ln = f["lines"].setdefault(line, dict(n=0, a=0, hits=[]))
        f["n"] += n
        ln["n"] += n
        if outcome == "accepted":
            f["a"] += n
            ln["a"] += n
            what = f"skip {insn}" if kind == "skip" else f"{reg} = 0 after {insn}"
            ln["hits"].append(f"{what} ({address})" + (f" ×{n}" if n > 1 else "") + (" in the random sample" if region == "check" else ""))
    data["slot"] = dict(q("SELECT build, count(*) FROM results WHERE detail LIKE 'jumped into the image slot' GROUP BY 1"))
    data["slot_bad"] = dict(q("SELECT build, count(*) FROM results WHERE detail LIKE 'jumped into the image slot (%' GROUP BY 1"))
    data["campaigns"] = q("SELECT build, region, population, runs, seconds, workers, seed FROM campaigns")
    return data


def hold_back(data):
    """The same data with every function of the signature library folded into one row, without line numbers."""
    heat = {}
    for func, builds in data["heat"].items():
        for b, f in builds.items():
            if area(f["file"]) == "lib":
                x = heat.setdefault(LIBRARY, {}).setdefault(b, dict(file="third_party/mldsa-native-2.1.0", n=0, a=0, lines={}))
                x["n"] += f["n"]
                x["a"] += f["a"]
            else:
                heat.setdefault(func, {})[b] = f
    return {**data, "heat": heat}


def summary(data):
    """Every count behind the tables, without the 588,110 single runs."""
    keep = {k: data[k] for k in ("builds", "exact", "sample", "stage1")}
    keep["campaigns"] = [dict(zip(("build", "region", "population", "runs", "seconds", "workers", "seed"), c)) for c in data["campaigns"]]
    keep["heat"] = {f: {b: [x["n"], x["a"]] for b, x in builds.items()} for f, builds in hold_back(data)["heat"].items()}
    return keep


def source_lines(data):
    """The C text for every function in the heat map."""
    text = {}
    for func, builds in data["heat"].items():
        for b, f in builds.items():
            path = ROOT / f["file"]
            if not path.is_file():
                continue
            nums = [n for n in f["lines"] if n]
            if not nums:
                continue
            src = path.read_text(encoding="utf-8").split("\n")
            keep = text.setdefault(f["file"], {})
            for n in range(max(1, min(nums) - 2), min(len(src), max(nums) + 2) + 1):
                keep[n] = src[n - 1]
    return text


def pct(x, digits=3):
    return f"{100 * x:.{digits}f}%"


def md_table(head, rows):
    return "\n".join(["| " + " | ".join(head) + " |", "|" + "---|" * len(head)] + ["| " + " | ".join(str(c) for c in r) + " |" for r in rows])


def html_table(head, rows, cls=""):
    return (f'<div class="scroll"><table class="{cls}"><thead><tr>' + "".join(f"<th scope='col'>{html.escape(str(h))}</th>" for h in head) + "</tr></thead><tbody>" +
            "".join("<tr>" + "".join((f"<th scope='row'>{html.escape(str(c))}</th>" if i == 0 else f"<td>{html.escape(str(c))}</td>") for i, c in enumerate(r)) + "</tr>" for r in rows) +
            "</tbody></table></div>")


def tables(d):
    n = lambda x: f"{x:,}"
    name = lambda b: f"Level {b[5]}, -{b[7:]}"
    t = {}
    t["exact"] = (["Build", "Faults tested", "Wrongly accepted", "…in bootloader code", "…in the signature library", "…in memset", "Refused", "Crashed", "Hung"],
                  [[name(b), n(e["runs"]), n(e["accepted"]), *(n(e["area"][k]) for k in AREAS), n(e["rejected"]), n(e["crashed"]), n(e["hung"])]
                   for b, e in d["exact"].items()])
    rows = []
    for b in BUILDS:
        for kind, label in (("skip", "skip"), ("zero", "result = 0")):
            s = d["sample"].get(b, {}).get(kind)
            if s:
                runs = sum(s.values())
                u = upper95(s["accepted"], runs)
                rows.append([name(b), label, n(runs), n(s["accepted"]), ("below " if not s["accepted"] else "up to ") + pct(u),
                             n(s["rejected"]), n(s["crashed"]), n(s["hung"])])
    t["sample"] = (["Build", "Fault type", "Random faults", "Wrongly accepted", "True rate (95% limit)", "Refused", "Crashed", "Hung"], rows)
    t["stage1"] = (["Compiled with", "Faults tested", "Wrongly accepted", "Refused", "Crashed", "Hung"],
                   [["-" + b[7:], n(sum(s.values())), *(n(s.get(o, 0)) for o in OUT)] for b, s in sorted(d["stage1"].items())])
    rows = []
    for b in BUILDS:
        x, base = d["builds"][b], d["builds"][f"level0-{b[7:]}"]
        dc, ds = x["code"] - base["code"], x["good"] - base["good"]
        rows.append([name(b), n(x["code"]), "–" if b[5] == "0" else f"+{dc} (+{100 * dc / base['code']:.1f}%)", n(x["good"]),
                     "–" if b[5] == "0" else f"+{ds} (+{100 * ds / base['good']:.3f}%)", n(x["stack"])])
    t["cost"] = (["Build", "Code size (bytes)", "Extra code", "Instructions in a normal start", "Extra instructions", "Stack used (bytes)"], rows)
    return t


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--db", type=Path, default=db.PATH)
    ap.add_argument("--out", type=Path, default=ROOT)
    a = ap.parse_args()
    if not a.db.exists():
        sys.exit("There are no saved runs here yet. Start with: python run.py quick")
    con = db.connect(a.db)
    d = load(con)
    missing = [b for b in BUILDS if not d["exact"][b]["runs"] or b not in d["sample"]]
    if missing:
        print("Not finished yet, so these builds have gaps in the report:", ", ".join(missing))
    t = tables(d)
    rounds = [json.loads((ROOT / f"results/round{i}.json").read_text(encoding="utf-8")) for i in (1, 2, 3)]
    index = json.loads((ROOT / "firmware/images/index.json").read_text())
    a.out.mkdir(parents=True, exist_ok=True)
    facts = report_text.facts(d, rounds, index, con)
    (a.out / "REPORT.md").write_text(report_text.markdown(d, facts, {k: md_table(*v) for k, v in t.items()}), encoding="utf-8", newline="\n")
    public, full = hold_back(d), a.out / "private-reports"
    full.mkdir(exist_ok=True)
    for data, path in ((public, a.out / "results.html"), (d, full / "results-full.html")):
        path.write_text(report_text.webpage(data, facts, {k: html_table(*v) for k, v in t.items()}, source_lines(data)), encoding="utf-8", newline="\n")
    counts = a.out / ("results/summary.json" if a.out == ROOT else "summary.json")
    counts.write_text(json.dumps(summary(d), indent=1) + "\n", encoding="utf-8", newline="\n")
    (a.out / "story.html").write_text(story.page(report_text.story_facts(d, facts)), encoding="utf-8", newline="\n")
    print("wrote REPORT.md, results.html and story.html in", a.out)


if __name__ == "__main__":
    main()
