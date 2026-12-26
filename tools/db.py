"""The results store: one SQLite file, one row for each run."""
import sqlite3
from pathlib import Path

PATH = Path(__file__).resolve().parent.parent / "results/results.sqlite"
SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS builds(
  name TEXT PRIMARY KEY, level INTEGER, opt TEXT, code_sha256 TEXT,
  code_bytes INTEGER, steps_good INTEGER, steps_altered INTEGER, stack_bytes INTEGER,
  check_starts INTEGER, decision_starts INTEGER);
CREATE TABLE IF NOT EXISTS sites(              -- machine address -> C function and line
  build TEXT, addr INTEGER, insn TEXT, func TEXT, file TEXT, line INTEGER, symbol TEXT,
  PRIMARY KEY(build, addr)) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS campaigns(
  id INTEGER PRIMARY KEY, build TEXT, region TEXT, mode TEXT, seed TEXT, population INTEGER,
  runs INTEGER, seconds REAL, workers INTEGER, step_limit INTEGER, digest TEXT,
  UNIQUE(build, region));
CREATE TABLE IF NOT EXISTS runs(
  campaign INTEGER, step INTEGER, kind TEXT, reg TEXT, addr INTEGER, outcome TEXT, detail TEXT,
  PRIMARY KEY(campaign, step, kind, reg)) WITHOUT ROWID;
CREATE VIEW IF NOT EXISTS results AS
  SELECT c.build, b.level, b.opt, c.region, c.mode, r.step, r.kind, r.reg, printf('0x%08x', r.addr) AS address,
         s.insn, s.func, s.file, s.line, r.outcome, r.detail
  FROM runs r JOIN campaigns c ON c.id = r.campaign JOIN builds b ON b.name = c.build
  JOIN sites s ON s.build = c.build AND s.addr = r.addr;
"""


def connect(path=PATH):
    path.parent.mkdir(parents=True, exist_ok=True)
    con = sqlite3.connect(path)
    con.executescript(SCHEMA)
    return con
