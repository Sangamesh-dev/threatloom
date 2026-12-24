"""The link command: session database in, evidence database out. Stores each piece of evidence once with its members, never pairs."""
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import duckdb

from threatloom.evidence import find_evidence
from threatloom.groups import build_groups
from threatloom.masking import RULES_VERSION
from threatloom.store import Database, StoreError, _naive_utc
from threatloom.tooling import Script, cluster, families

LINK_RULES = "l4"
SCHEMA = """
CREATE TABLE link_runs (source_name VARCHAR, source_rules VARCHAR, source_started_at TIMESTAMP, link_rules VARCHAR, started_at TIMESTAMP,
    finished_at TIMESTAMP, source_ips BIGINT, trivial_hashes BIGINT, long_lists BIGINT);
CREATE TABLE evidence (evidence_id VARCHAR PRIMARY KEY, kind VARCHAR NOT NULL, ips BIGINT NOT NULL, sessions BIGINT NOT NULL,
    templates BIGINT NOT NULL, rarity DOUBLE NOT NULL, common BOOLEAN NOT NULL);
CREATE TABLE evidence_members (evidence_id VARCHAR NOT NULL, session_key VARCHAR NOT NULL);
CREATE TABLE artefact_groups (group_id VARCHAR NOT NULL, evidence_id VARCHAR PRIMARY KEY);
CREATE TABLE group_links (evidence_a VARCHAR NOT NULL, evidence_b VARCHAR NOT NULL, shared_ips BIGINT NOT NULL,
    shared_sessions BIGINT NOT NULL, decision VARCHAR NOT NULL);
CREATE TABLE tooling_clusters (cluster_id VARCHAR PRIMARY KEY, templates BIGINT NOT NULL, ips BIGINT NOT NULL,
    sessions BIGINT NOT NULL, weak BOOLEAN NOT NULL);
CREATE TABLE cluster_members (cluster_id VARCHAR NOT NULL, template_id VARCHAR PRIMARY KEY, similarity DOUBLE NOT NULL);
CREATE TABLE cluster_evidence (cluster_id VARCHAR NOT NULL, template_id VARCHAR NOT NULL, words VARCHAR NOT NULL, weight DOUBLE NOT NULL);
CREATE TABLE script_families (family_id VARCHAR PRIMARY KEY, clusters BIGINT NOT NULL, templates BIGINT NOT NULL, ips BIGINT NOT NULL,
    sessions BIGINT NOT NULL);
CREATE TABLE cluster_families (family_id VARCHAR NOT NULL, cluster_id VARCHAR PRIMARY KEY);
"""


def _attach(con, source: Path) -> datetime:
    """Attach the session database read-only as src. Returns when it was built."""
    try:
        con.execute("ATTACH '{}' AS src (READ_ONLY)".format(str(source).replace("'", "''")))
        runs = con.execute("SELECT rules_version, started_at FROM src.runs").fetchall()
    except duckdb.Error:
        raise StoreError(f"{source.name} can't be read as a ThreatLoom database") from None
    if len(runs) != 1 or runs[0][0] != RULES_VERSION:
        raise StoreError(f"{source.name} is unfinished or was built with other rules than {RULES_VERSION}. Run ingest again")
    return runs[0][1]


def load_scripts(con) -> list[Script]:
    """Every script in the database attached as src, with how many IPs and sessions ran it."""
    return [Script(*row) for row in con.execute("""SELECT template_id, any_value(masked_text), any_value(skeleton), count(DISTINCT src_id), count(*)
        FROM src.sessions JOIN src.templates USING (template_id) GROUP BY template_id ORDER BY template_id""").fetchall()]


def _store_clusters(db: Database) -> None:
    scripts = load_scripts(db.con)
    members = sorted(cluster(scripts))
    db.insert("cluster_members", [(m.cluster_id, m.template_id, m.similarity) for m in members])
    db.insert("cluster_evidence", [(m.cluster_id, m.template_id, words, weight) for m in members for words, weight in m.why])
    db.con.execute("""INSERT INTO tooling_clusters
        SELECT cluster_id, count(DISTINCT template_id), count(DISTINCT src_id), count(*), cluster_id IN (SELECT unnest(?::VARCHAR[]))
        FROM cluster_members JOIN src.sessions USING (template_id) GROUP BY cluster_id ORDER BY cluster_id""", [[m.cluster_id for m in members if m.weak]])
    family = families(scripts)
    db.insert("cluster_families", sorted({(family[m.cluster_id], m.cluster_id) for m in members if not m.weak}))
    db.con.execute("""INSERT INTO script_families
        SELECT family_id, count(DISTINCT cluster_id), count(DISTINCT template_id), count(DISTINCT src_id), count(*)
        FROM cluster_families JOIN cluster_members USING (cluster_id) JOIN src.sessions USING (template_id) GROUP BY family_id ORDER BY family_id""")


def link(source: Path, out: Path) -> None:
    started, clock = datetime.now(timezone.utc), time.perf_counter()
    if source.resolve() == out.resolve():
        raise StoreError("--out can't be the database being read")
    out.parent.mkdir(parents=True, exist_ok=True)
    db = Database(out, SCHEMA)
    try:
        built = _attach(db.con, source)
        evidence, counts = find_evidence(db.con)
        db.insert("evidence", evidence)
        db.con.execute("INSERT INTO evidence_members SELECT evidence_id, session_key FROM members ORDER BY ALL")
        rows = db.con.execute("SELECT * FROM members")
        groups, links = build_groups(evidence, (row for part in iter(lambda: rows.fetchmany(50_000), []) for row in part))
        db.insert("artefact_groups", sorted((g, e) for e, g in groups.items()))
        db.insert("group_links", links)
        _store_clusters(db)
        across, one_ip, weak, weak_across = db.con.execute("""SELECT count(*) FILTER (NOT weak AND ips > 1), count(*) FILTER (NOT weak AND ips = 1),
            count(*) FILTER (weak), count(*) FILTER (weak AND ips > 1) FROM tooling_clusters""").fetchone()
        shared, one_ip_families = db.con.execute("SELECT count(*) FILTER (ips > 1), count(*) FILTER (ips = 1) FROM script_families").fetchone()
        db.insert("link_runs", [(source.name, RULES_VERSION, built, LINK_RULES, _naive_utc(started), _naive_utc(datetime.now(timezone.utc)),
                                 counts["source_ips"], counts["trivial_hashes"], counts["long_lists"])])
    except BaseException:
        db.abort()
        raise
    db.publish()
    common = sum(e.common for e in evidence)
    sizes = Counter(groups.values()).values()
    print(f"{shared} script families seen from two or more IPs, holding {across} tooling clusters\n"
          f"source IPs {counts['source_ips']}\n"
          f"shared evidence {len(evidence)}: {len(evidence) - common} rare, {common} common, by kind {dict(sorted(Counter(e.kind for e in evidence).items()))}\n"
          f"trivial files ignored {counts['trivial_hashes']}, long host lists {counts['long_lists']}\n"
          f"tooling clusters across IPs {across}, from one IP {one_ip}, weak, short scripts {weak} ({weak_across} across IPs)\n"
          f"script families from one IP {one_ip_families}\n"
          f"artefact groups {len(sizes)}: {sum(n == 1 for n in sizes)} with one piece of evidence, {sum(n > 1 for n in sizes)} with two or more, "
          f"largest {max(sizes, default=0)} pieces\n"
          f"sessions listed as members {sum(e.sessions for e in evidence)}\n"
          f"database {out.name}, {out.stat().st_size / 1e6:.1f} MB, {time.perf_counter() - clock:.1f} seconds")
