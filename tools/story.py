"""Make story.html: the project as a picture story for a five-year-old and a grown-up.
All numbers come in from the results store (see report.py). No internet, no outside files."""
import json
import drawing as d

STEPS = [  # child words, real words, the characters that light up
    ("A machine builds the code for Beep's brain.", "The ARM compiler turns the C bootloader into machine code.", "cmp boot"),
    ("Toy Maker sends good books and naughty books.", "The signer makes one good image and {altered} altered ones, signed with ML-DSA-44.", "sig emu"),
    ("Beep's brain goes into the pretend Beep.", "The machine code is loaded into the Unicorn emulator.", "boot emu"),
    ("We take photos, so we can go back in time.", "Snapshots save the whole state, so each test starts quickly.", "emu cam"),
    ("Rocky gives one poke. Oh no!", "The fault model skips one instruction, or sets one result to zero.", "roc emu"),
    ("Olive looks. Did Beep say no?", "The run ends: image started, refused, crashed or stuck.", "emu owl"),
    ("Olive writes it in the big notebook.", "The result and its line of C code are saved in SQLite.", "owl log"),
    ("All the notes make a map of weak spots.", "A heat map shows which lines can be tricked.", "log map"),
    ("We fix the weak spots, and start again.", "Protections are added, the code is rebuilt, and every test runs again.", "map boot"),
]
CAST = [
    (d.robot(), "Beep", "He wakes up and reads a book.", "The device and its bootloader"),
    (d.animal("bear", hat="crown", pose="wave"), "Toy Maker", "She stamps the good books.", "The person who signs the software"),
    (d.book(d.CORAL, "good"), "The good book", "It has a real gold stamp.", "Good firmware with an ML-DSA signature"),
    (d.book(d.GREY, "bad"), "The naughty book", "Its stamp is wrong.", "Changed firmware"),
    (d.animal("raccoon", "sneaky", pose="point"), "Rocky", "He pokes Beep. Beep skips a step!", "A fault, also called a glitch"),
    (d.animal("owl", hat="det", pose="hold"), "Olive", "She writes down what happened.", "The test program"),
]
NODES = {  # column, row, width in columns, drawing, size, child name, real name
    "cmp": (0, 0, 1, d.machine(), .5, "Robot builder", "ARM compiler"),
    "boot": (1, 0, 1, d.robot(), .5, "Beep's brain", "Bootloader in C"),
    "map": (2, 0, 1, d.chart(), .66, "Weak-spot map", "Heat map of C lines"),
    "log": (3, 0, 1, d.book(d.TEAL, "none", "happy"), .64, "Big notebook", "SQLite results"),
    "sig": (0, 1, 1, d.animal("bear", hat="crown"), .5, "Toy Maker", "Image signer"),
    "emu": (1, 1, 2, d.laptop(None) + d.g(0, -32, .42, d.robot()), .72, "Pretend Beep in the computer", "Unicorn emulator, running the real machine code"),
    "owl": (3, 1, 1, d.animal("owl", hat="det"), .5, "Olive", "The test program"),
    "cam": (1, 2, 1, d.cam(), .85, "Camera", "Saved snapshots"),
    "roc": (2, 2, 1, d.animal("raccoon", "sneaky", pose="up"), .5, "Rocky", "A fault, or glitch"),
}
EDGES = [("cmp", "boot"), ("sig", "emu"), ("boot", "emu"), ("emu", "cam"), ("roc", "emu"), ("emu", "owl"), ("owl", "log"),
         ("log", "map"), ("map", "boot")]


def flow():
    cw, rh, w0, h0, box = 400, 336, 292, 252, {}
    out = d.R(3, 3, 1594, 3 * rh - 4, 40, "#F6FAFF", 6)
    for k, (c, r, span, *_) in NODES.items():
        box[k] = (c * cw + (cw - w0) / 2, 36 + r * rh, w0 + (span - 1) * cw, h0)
    for n, (a, b) in enumerate(EDGES, 1):
        A, B = box[a], box[b]
        col = "#C93F36" if a == "roc" else "#3D5A94"
        if abs(A[1] - B[1]) < 2:  # side by side
            y = A[1] + h0 / 2
            x1, x2 = (A[0] + A[2] + 8, B[0] - 10) if A[0] < B[0] else (A[0] - 8, B[0] + B[2] + 10)
            s = 1 if x2 > x1 else -1
            line = d.P(f"M{x1} {y} H{x2 - 14 * s}", sw=10, o=col) + d.P(f"M{x2 - 22 * s} {y - 16} L{x2} {y} L{x2 - 22 * s} {y + 16} Z", col, 4, col)
            bx, by, start, end = (x1 + x2) / 2, y - 48, (x1, y), (x2, y)
        else:
            narrow = A if A[2] <= B[2] else B
            x = narrow[0] + narrow[2] / 2
            y1, y2 = (A[1] + h0 + 8, B[1] - 10) if A[1] < B[1] else (A[1] - 8, B[1] + h0 + 10)
            s = 1 if y2 > y1 else -1
            line = d.P(f"M{x} {y1} V{y2 - 14 * s}", sw=10, o=col) + d.P(f"M{x - 16} {y2 - 22 * s} L{x} {y2} L{x + 16} {y2 - 22 * s} Z", col, 4, col)
            bx, by, start, end = x + 52, (y1 + y2) / 2, (x, y1), (x, y2)
        dot = f'<circle class="dot" r="15" fill="#FFD24A" stroke="{d.O}" stroke-width="5" style="--x1:{start[0]}px;--y1:{start[1]}px;--x2:{end[0]}px;--y2:{end[1]}px"/>'
        num = d.C(bx, by, 28, col, 5) + d.T(bx, by + 12, n, 34, 700, d.WHITE)
        out += f'<g class="edge" data-n="{n}">{line}{num}{dot}</g>'
    for k, (_, _, _, art, size, name, real) in NODES.items():
        x, y, w, h = box[k]
        out += (f'<g class="node" data-k="{k}">' + f'<rect class="card" x="{x}" y="{y}" width="{w}" height="{h}" rx="26" fill="#fff" stroke="{d.O}" stroke-width="6"/>' +
                d.g(x + w / 2, y + 140, size * 1.12, art) + d.T(x + w / 2, y + 187, name, 35, 700) +
                d.T(x + w / 2, y + 226, real, 27, 500, "#3F4C69") + "</g>")
    return f'<svg viewBox="0 0 1600 {3 * rh + 2}" role="img" aria-label="The whole journey in nine numbered steps">{out}</svg>'


def beep_result(art, name, tricks, real):
    dots = "".join(f'<circle cx="{26 + (i % 10) * 34}" cy="{24 + (i // 10) * 34}" r="12" fill="#C93F36" stroke="{d.O}" stroke-width="4"/>' for i in range(tricks))
    rows = max(3, (tricks + 9) // 10)
    label = f"{tricks} time{'' if tricks == 1 else 's'}" if tricks else "0 times!"
    return (f'<li><svg viewBox="-150 -246 300 256" aria-hidden="true">{art}</svg><h3>{name}</h3>'
            f'<p class="big">{label}</p><svg viewBox="0 0 360 {rows * 34 + 14}" class="dots" aria-hidden="true">{dots}</svg><p class="real">{real}</p></li>')


def page(data):
    steps = [(a, b.format(**data)) for a, b, _ in STEPS]
    cast = "".join(f'<li><svg viewBox="-118 -246 236 262" aria-hidden="true">{art}</svg><h3>{n}</h3><p>{job}</p><p class="real">{real}</p></li>'
                   for art, n, job, real in CAST)
    lv = data["levels"]
    found = (beep_result(d.robot(d.GREY, "wow"), "Weak Beep", lv[0], "Level 0: no protections") +
             beep_result(d.robot(d.BLUE, "think"), "Beep looks twice", lv[1], "Level 1: the bootloader is protected") +
             beep_result(d.robot(d.TEAL, "happy", "up") + d.g(78, -10, .42, d.shield()), "Strong Beep", lv[2], "Level 2: the signature check is protected too"))
    slides = [("Meet the friends.", "Every friend stands for a real part of the project.", "cast")]
    slides += [(a, b, "flow") for a, b in steps]
    slides += [("How many pokes tricked Beep?", data["result_note"], "found"),
               ("Now you! How would you help Beep say no?", data["limit_note"], "end")]
    html = PAGE
    for key, value in {"CAST": cast, "FLOW": flow(), "FOUND": found, "SLIDES": json.dumps(slides, ensure_ascii=False).replace("</", "<\\/"),
                       "LIGHT": json.dumps([s[2] for s in STEPS]),
                       "ENDART": d.g(0, 0, 1, d.robot(d.TEAL, "happy", "up")) + d.g(-190, 0, .95, d.book(d.CORAL, "good")) + d.g(-190, -178, .5, d.tick()) +
                       d.g(215, 0, 1, d.animal("raccoon", "sad"))}.items():
        html = html.replace("{{" + key + "}}", value)
    assert "{{" not in html
    return html


PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Beep and the Naughty Book</title>
<style>
:root { color-scheme: light; --ink: #23304D; --soft: #36425E; --paper: #D9ECFF; --sun: #FFD24A; }
* { box-sizing: border-box; }
body { margin: 0; min-height: 100vh; display: flex; flex-direction: column; background: var(--paper); color: var(--ink);
  font-family: "Century Gothic", "Trebuchet MS", "Segoe UI", sans-serif; }
header { padding: 14px 24px 0; text-align: center; }
h1 { margin: 0; font-size: clamp(20px, 2vw, 27px); line-height: 1.15; }
main { flex: 1; width: min(1240px, 100%); margin: 0 auto; padding: 4px 20px 8px; display: flex; flex-direction: column; justify-content: center; }
#words { text-align: center; }
#say { margin: 4px 0; font-size: clamp(28px, 3.3vw, 44px); font-weight: 700; line-height: 1.2; text-wrap: balance; }
#real { margin: 0 auto; max-width: 70ch; font-size: 17px; line-height: 1.45; color: var(--soft); }
#real b { color: var(--ink); }
.view[hidden] { display: none; }
svg { display: block; width: 100%; height: auto; }
svg text { font-family: inherit; }
#flow { margin-top: 10px; }
#flow svg { max-height: max(420px, calc(100vh - 268px)); }
.cards { list-style: none; margin: 8px 0; padding: 0; display: grid; gap: 16px; grid-template-columns: repeat(3, 1fr); }
.cards li { background: #fff; border: 4px solid var(--ink); border-radius: 26px; padding: 12px 14px 16px; text-align: center; }
.cards svg { height: 132px; }
#cast .cards li { display: grid; grid-template-columns: 108px 1fr; column-gap: 12px; align-content: center; text-align: left; padding: 14px; }
#cast .cards svg { grid-row: 1 / 4; height: 128px; align-self: center; }
.cards h3 { margin: 6px 0 2px; font-size: 25px; }
.cards p { margin: 0; font-size: 20px; line-height: 1.3; }
.cards .real { margin-top: 6px; font-size: 15px; color: var(--soft); }
.cards .big { font-size: 40px; font-weight: 700; line-height: 1.2; }
.cards .dots { height: 96px; margin: 6px 0; }
#end svg { max-height: 46vh; }
.node, .edge { opacity: .3; }
.done { opacity: .72; }
.on { opacity: 1; }
.on .card { fill: #FFF3C4; stroke-width: 11; }
.dot { opacity: 0; transform: translate(var(--x2), var(--y2)); }
.on .dot { opacity: 1; }
nav { position: sticky; bottom: 0; display: flex; gap: 14px; align-items: center; justify-content: center; flex-wrap: wrap; padding: 8px 20px 14px; background: var(--paper); }
button { font: inherit; color: var(--ink); cursor: pointer; }
nav > button { min-width: 150px; min-height: 64px; padding: 10px 26px; font-size: 26px; font-weight: 700; border: 5px solid var(--ink); border-radius: 34px; background: #fff; }
#next { background: var(--sun); }
nav > button:disabled { opacity: .35; cursor: default; }
button:focus-visible { outline: 6px solid #1F5FBF; outline-offset: 4px; }
#count { min-width: 118px; text-align: center; font-size: 20px; font-variant-numeric: tabular-nums; }
@media (prefers-reduced-motion: no-preference) {
  .node, .edge { transition: opacity .35s; }
  .on .dot { animation: go 1.5s ease-in-out .15s 3 both; }
  @keyframes go { from { transform: translate(var(--x1), var(--y1)); } to { transform: translate(var(--x2), var(--y2)); } }
}
@media (max-width: 760px) {
  .cards { grid-template-columns: repeat(2, 1fr); gap: 10px; }
  #found .cards { grid-template-columns: 1fr; }
  #cast .cards li { display: block; text-align: center; }
  .cards h3 { font-size: 21px; } .cards p { font-size: 17px; } .cards svg { height: 96px; }
  nav { flex-wrap: nowrap; gap: 8px; padding: 8px 10px 12px; }
  nav > button { min-width: 100px; min-height: 58px; font-size: 21px; padding: 8px 12px; }
  #count { min-width: 0; font-size: 16px; }
}
</style>
</head>
<body>
<header><h1>Beep and the Naughty Book</h1></header>
<main>
  <section id="words" aria-live="polite"><h2 id="say"></h2><p id="real"></p></section>
  <section class="view" id="cast"><ul class="cards">{{CAST}}</ul></section>
  <section class="view" id="flow" hidden>{{FLOW}}</section>
  <section class="view" id="found" hidden><ul class="cards">{{FOUND}}</ul></section>
  <section class="view" id="end" hidden><svg viewBox="-340 -250 680 290" role="img" aria-label="Beep holds up his arms next to the good book. Rocky looks sorry.">{{ENDART}}</svg></section>
</main>
<nav aria-label="Story pages">
  <button id="back" type="button">Back</button>
  <span id="count"></span>
  <button id="next" type="button">Next</button>
</nav>
<noscript><p style="padding:20px;font-size:20px">This story needs JavaScript to turn its pages.</p></noscript>
<script>
const slides = {{SLIDES}}, light = {{LIGHT}};
const $ = id => document.getElementById(id);
let at = 0;
function show(n) {
  at = Math.max(0, Math.min(slides.length - 1, n));
  const [say, real, view] = slides[at];
  $("say").textContent = say;
  $("real").textContent = "";
  $("real").append(Object.assign(document.createElement("b"), { textContent: "For grown-ups: " }), real);
  document.querySelectorAll(".view").forEach(v => v.hidden = v.id !== view);
  if (view === "flow") {
    const on = light[at - 1].split(" ");
    const seen = new Set(light.slice(0, at - 1).join(" ").split(" "));
    document.querySelectorAll(".node").forEach(e => {
      e.classList.toggle("on", on.includes(e.dataset.k));
      e.classList.toggle("done", seen.has(e.dataset.k));
    });
    document.querySelectorAll(".edge").forEach(e => {
      e.classList.toggle("on", +e.dataset.n === at);
      e.classList.toggle("done", +e.dataset.n < at);
    });
  }
  $("count").textContent = "Page " + (at + 1) + " of " + slides.length;
  $("back").disabled = at === 0;
  $("next").textContent = at === slides.length - 1 ? "Again!" : "Next";
}
const next = () => show(at === slides.length - 1 ? 0 : at + 1);
$("next").addEventListener("click", next);
$("back").addEventListener("click", () => { show(at - 1); if (at === 0) $("next").focus(); });
document.addEventListener("keydown", e => {
  if (e.ctrlKey || e.altKey || e.metaKey) return;
  if (e.key === "ArrowRight") next();
  else if (e.key === "ArrowLeft") show(at - 1);
  else if (e.key === "Home") show(0);
  else if (e.key === "End") show(slides.length - 1);
  else return;
  e.preventDefault();
});
show(0);
</script>
</body>
</html>
"""
