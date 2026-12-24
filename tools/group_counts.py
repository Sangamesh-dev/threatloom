"""Group a finished ThreatLoom database with the Milestone 1 grouping code. Prints counts only.

  python tools/group_counts.py data/threatloom.duckdb [datacheck/results/cow160.json]

With a results file, it also says which counts differ. The strict count is
known to be unreliable for databases built with rules older than m2.5.
"""
import collections
import json
import sys
from pathlib import Path

import duckdb

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "datacheck"))
import profile_dataset as m1  # noqa: E402


def report(db: str) -> dict:
    c = m1.Counter()
    with duckdb.connect(db, read_only=True) as con:
        c.stats.update(dict(zip(("events", "files"), con.execute("SELECT events, files FROM runs").fetchone())))
        c.stats["command_groups"] = con.execute("SELECT count(*) FROM sessions").fetchone()[0]
        c.cmd_ips = {x for x, in con.execute("SELECT DISTINCT src_id FROM sessions").fetchall()}
        c.tmpl = collections.Counter(dict(con.execute("SELECT template_id, count(*) FROM sessions GROUP BY 1").fetchall()))
        found = collections.defaultdict(set)
        for session, kind, artefact in con.execute(
                "SELECT DISTINCT session_key, kind, artefact_id FROM session_artefacts JOIN artefacts USING (artefact_id)").fetchall():
            found[session].add((kind, artefact))
        c.stats["groups_with_artefact"] = len(found)
        for session, ip, template, skeleton in con.execute(
                "SELECT session_key, src_id, template_id, skeleton FROM sessions JOIN templates USING (template_id)").fetchall():
            if session in found:
                c.units.add((ip, template, skeleton, frozenset(found[session])))
    return c.report()


if __name__ == "__main__":
    got = report(sys.argv[1])
    for name, key in (("sessions", "command_groups"), ("templates", "templates"), ("loose", "usable_A"),
                      ("independent", "usable_C"), ("strict", "usable_C_skeleton")):
        print(f"{name}: {got[key]}")
    if len(sys.argv) > 2:
        want = json.loads(Path(sys.argv[2]).read_text())
        skip = {"source_ips", "days"}           # the database only holds sessions that typed commands
        tidy = lambda v: sorted(json.dumps(x, sort_keys=True) for x in v) if isinstance(v, list) else v
        # Group lists are cut to the largest few, and ties fall in any order, so compare group sizes only.
        same = lambda k: [r[0] for r in got[k]] == [r[0] for r in want[k]] if k.startswith(("A_", "C_")) else tidy(got[k]) == tidy(want[k])
        keys = [k for k in want if k not in skip]
        different = [k for k in keys if not same(k)]
        print(f"compared {len(keys)} values with {Path(sys.argv[2]).name}; different: {different or 'none'}")
        sys.exit(bool(different))
