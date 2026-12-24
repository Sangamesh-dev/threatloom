"""The export for the public demo: only our own texts, counts, made-up IDs and approved words get out. Made-up data only."""
import csv
import json
import sys
from datetime import datetime, timezone

import duckdb
import pytest

from conftest import ROOT
from threatloom.link import link
from threatloom.masking import RULES_VERSION
from threatloom.sessions import Session
from threatloom.store import Store

sys.path.append(str(ROOT / "tools"))
import evaluate  # noqa: E402
import export  # noqa: E402

KEY = "test-key-" + "k" * 32
NOW = datetime(2025, 7, 1, 10, tzinfo=timezone.utc)
NATO = "alpha bravo charlie delta foxtrot golf hotel india juliet kilo lima mike november oscar papa quebec romeo sierra tango victor whiskey xray"
MAIN = f"cd <file>; wget <url> -q; chmod x setup.sh; sh {NATO}"
OTHER = "cd <file>; wget <url>; chmod x <file>; sh " + " ".join("other" + w for w in NATO.split())
SKELETON = "cd wget chmod sh"
SCORES = evaluate.score({n: "j" if n < 48 else "n" for n in range(1, 51)}, {n: n % 2 == 0 for n in range(1, 51)})
LEAKS = {"ipv4": "10.20.30.40", "ipv6": "2001:db8::1", "domain": "evil.example", "url": "http://evil", "defanged_url": "hxxp://evil[.]example",
         "ssh_key": "ssh-rsa", "email": "me@evil", "sha256": "ab" * 32, "session_key": "0123456789abcdef" * 2, "src_id": "f" * 32,
         "evidence_id": "9c" * 32, "base64": "QWxhZGRpbjpvcGVuIHNlc2FtZQ", "raw_value": "plainrawvalue"}


@pytest.fixture
def project(tmp_path, monkeypatch):
    """Two databases. MAIN ran from 20 IPs, OTHER from 19. A host and a file were used together by 3 IPs, another host by 2."""
    monkeypatch.setenv("THREATLOOM_HASH_KEY", KEY)
    monkeypatch.setattr(export, "DATA", tmp_path)
    (tmp_path / "review").mkdir()

    def build(host="evil.example", file="a" * 64, second="second.example"):
        rows = [(ip, MAIN) for ip in range(1, 21)] + [(1, MAIN + " extra")] + [(ip, OTHER) for ip in range(21, 40)] + [(50, "ls evilshort")]
        both = {("host", host, 0), ("hash", file, None)}
        held = {1: both, 2: both, 3: both, 21: {("host", second, 0)}, 22: {("host", second, 0)}}
        store = Store(tmp_path / "threatloom.duckdb", KEY.encode())
        store.add_file([Session("logfile_one", "sensor", f"s{n}", f"1.2.9.{ip}", NOW, 1, text, SKELETON if len(text) > 50 else "ls", frozenset(held.get(ip, ())))
                        for n, (ip, text) in enumerate(rows)], [])
        store.finish(dict(input_name="logs_folder", input_bytes=1, files=1, rules_version=RULES_VERSION, started_at=NOW, lines=1, events=1, other_events=0))
        link(tmp_path / "threatloom.duckdb", tmp_path / "links.duckdb")
        return tmp_path

    build()
    return build


def make(folder, approved=frozenset()):
    return export.build_export(folder / "links.duckdb", folder / "threatloom.duckdb", set(approved), SCORES)


def offered(folder):
    with duckdb.connect(str(folder / "links.duckdb"), read_only=True) as con:
        con.execute(f"ATTACH '{folder / 'threatloom.duckdb'}' AS src (READ_ONLY)")
        return export.words_to_approve(con)


# Script text

def test_unapproved_words_are_hidden():
    shown = export.safe_script("cd /tmp/evil; wget <url> && evil", set())
    assert shown == "cd [hidden]; wget <url> && [hidden]"


def test_approved_words_are_shown():
    assert export.safe_script("evil; ./run 'evil'", {"evil"}) == "evil; [hidden] 'evil'"


@pytest.mark.parametrize("flag", ["-psecret", "--password", "-p", "--p4ssw0rd"])
def test_a_flag_needs_approval_like_any_word(flag):
    assert export.safe_script(f"wget {flag}", set()) == "wget [hidden]"


@pytest.mark.parametrize("text", ["\x1b[31m", "\u202e", "caf\u00e9", "\x00", "ev\u200bil", "\u0665"])
def test_control_and_non_ascii_characters_never_pass(text):
    assert export.safe_script(f"cd {text}", {text}) == "cd [hidden]"


@pytest.mark.parametrize("text", ["<evil>", "5", "1234", "=-=-=-=-="])
def test_only_known_placeholders_masked_numbers_and_short_symbols_pass(text):
    assert "evil" not in export.safe_script(text, set()) and "[hidden]" in export.safe_script(text, set())


def test_long_scripts_are_cut_at_1500_characters():
    shown = export.safe_script("cd " * 2000, set())
    assert 1400 < len(shown) <= 1500 and shown.endswith(" [cut]")


@pytest.mark.parametrize("text", [MAIN, "a [hidden] b", "cd " * 2000, "<evil> \x1b[31m '\"` 5"])
def test_shown_text_passes_its_own_check(text):
    shown = export.safe_script(text, {"alpha"})
    assert export.safe_script(shown, {"alpha"}) == shown


# The word list

def test_words_from_20_ips_are_offered_with_their_counts(project, tmp_path):
    words = {w: (ips, scripts) for w, ips, scripts in offered(tmp_path)}
    assert words["alpha"] == (20, 2) and words["-q"] == (20, 2)


def test_a_word_from_19_ips_is_never_offered(project, tmp_path):
    assert not any(w.startswith("other") for w, *_ in offered(tmp_path))


def test_words_that_look_like_a_leak_or_need_no_approval_are_never_offered(project, tmp_path):
    words = {w for w, *_ in offered(tmp_path)}
    assert "setup.sh" not in words and not words & {"cd", "wget", "<url>", ";"}


def test_only_y_on_an_offered_word_counts(project, tmp_path):
    export.main(["words"])
    path = tmp_path / "review" / "words_to_approve.csv"
    with path.open(newline="", encoding="utf-8") as fh:
        rows = list(csv.DictReader(fh))
    assert {r["ok"] for r in rows} == {""} and export.approved_words() == set()
    marks = {"alpha": "y", "bravo": "n", "charlie": "yes?", "'-q": "Y"}
    with path.open("w", newline="", encoding="utf-8") as fh:
        writer = csv.DictWriter(fh, rows[0])
        writer.writeheader()
        writer.writerows([{**r, "ok": marks.get(r["word"], "")} for r in rows])
        writer.writerow({"no": 999, "word": "othergolf", "ips": 500, "scripts": 9, "ok": "y"})
    assert export.approved_words() == {"alpha", "-q"}


def test_a_formula_cannot_start_a_cell(project, tmp_path):
    export.main(["words"])
    assert ",'-q," in (tmp_path / "review" / "words_to_approve.csv").read_text(encoding="utf-8")


def test_the_word_list_is_never_overwritten(project, tmp_path):
    export.main(["words"])
    path = tmp_path / "review" / "words_to_approve.csv"
    path.write_text("mine", encoding="utf-8")
    with pytest.raises(SystemExit):
        export.main(["words"])
    assert path.read_text(encoding="utf-8") == "mine"


# The export

def test_families_and_clusters(project, tmp_path):
    first, second = make(tmp_path, {"alpha", "bravo", "charlie"})["families"]
    assert (first["id"], first["ips"], first["sessions"], first["scripts"], first["mixed"]) == ("F01", 20, 21, 2, True)
    assert (second["id"], second["ips"], second["mixed"]) == ("F02", 19, False)
    cluster, = first["clusters"]
    assert (cluster["id"], cluster["versions"], cluster["programs"]) == ("C001", 2, ["cd", "wget", "chmod", "sh"])
    assert 80 <= cluster["lowest_percent"] < 100 and "alpha bravo charlie" in cluster["script"]
    assert not any("[hidden]" in phrase for phrase in cluster["why"])


def test_groups_name_their_pieces_inside_the_group(project, tmp_path):
    first, second = make(tmp_path)["groups"]
    assert first == {"id": "G001", "ips": 3, "sessions": 4, "links": [{"a": "File 1", "b": "Host 1", "shared_ips": 3, "smaller_ips": 3}],
                     "pieces": [{"name": "File 1", "kind": "file", "ips": 3, "sessions": 4, "one_script": False},
                                {"name": "Host 1", "kind": "host", "ips": 3, "sessions": 4, "one_script": False}]}
    assert second["pieces"] == [{"name": "Host 1", "kind": "host", "ips": 2, "sessions": 2, "one_script": True}] and second["links"] == []


def test_ids_do_not_come_from_the_data(project, tmp_path):
    before = make(tmp_path)
    assert make(project("changed.example", "b" * 64, "more.example")) == before


def test_two_exports_are_identical(project, tmp_path):
    export.write_export(tmp_path / "a.json", set(), SCORES)
    export.write_export(tmp_path / "b.json", set(), SCORES)
    assert (tmp_path / "a.json").read_bytes() == (tmp_path / "b.json").read_bytes()


def test_the_score_and_its_label_are_exported_together(project, tmp_path):
    shown = make(tmp_path)["evaluation"]
    assert shown["verdict"] == evaluate.verdict(SCORES["overall"]) and shown["verdict"].startswith("**Target missed:**")
    assert (shown["label"], shown["correction"]) == (evaluate.LABEL, evaluate.CORRECTION)


def test_every_limit_and_the_credit_are_exported(project, tmp_path):
    made = make(tmp_path)
    assert made["limits"] == [list(x) for x in evaluate.LIMITS]
    credit = " ".join(made["about"]["credit"])
    assert all(part in credit for part in (
        "Mat\u00fa\u0161 Mikul\u00e1\u0161", "Patrik Kraj\u010d\u00edk", "Pavol Helebrandt", "Ivan Kotuliak", "https://zenodo.org/records/21260400",
        "https://creativecommons.org/licenses/by/4.0/", "filtered, masked, grouped and summarised", "no warranty", "do not endorse", "MIT", "keeps CC BY 4.0"))


# The two locks

def plant(made, text):
    made["families"][0]["clusters"][0]["script"] += f"; {text}"
    return made


@pytest.mark.parametrize("kind", [*LEAKS, "password"])
def test_lock_1_stops_text_nobody_approved(project, tmp_path, monkeypatch, kind):
    value, real = LEAKS.get(kind, "hunter"), export.build_export
    monkeypatch.setattr(export, "build_export", lambda *a: plant(real(*a), value))
    monkeypatch.setattr(export, "find_leaks", lambda *a: [])
    with pytest.raises(SystemExit) as stop:
        export.write_export(tmp_path / "x.json", set(), SCORES)
    assert "nobody approved" in str(stop.value) and value not in str(stop.value) and not (tmp_path / "x.json").exists()


@pytest.mark.parametrize("kind", LEAKS)
def test_lock_2_stops_a_leak_even_if_someone_approved_it(project, tmp_path, monkeypatch, kind):
    value, real, real_raw = LEAKS[kind], export.build_export, export.raw_values
    monkeypatch.setattr(export, "build_export", lambda *a: plant(real(*a), value))
    monkeypatch.setattr(export, "raw_values", lambda *a: real_raw(*a) | {"plainrawvalue"})
    monkeypatch.setattr(export, "check_text", lambda *a: None)
    with pytest.raises(SystemExit) as stop:
        export.write_export(tmp_path / "x.json", {value}, SCORES)
    assert "Leak found" in str(stop.value) and value not in str(stop.value) and not (tmp_path / "x.json").exists()


@pytest.mark.parametrize("change", [
    lambda e: e.update(extra="x"), lambda e: e["families"][0].update(id="F01evil"), lambda e: e["families"][0].update(ips="5"),
    lambda e: e["groups"][0]["pieces"][0].update(name="evil"), lambda e: e["groups"][0]["pieces"][0].update(kind="evil"),
    lambda e: e["groups"][0]["links"][0].update(a="Host 9 evil"), lambda e: e["about"].update(headline="evil"),
    lambda e: e["limits"].append(["evil", "evil"]), lambda e: e["evaluation"].update(verdict="evil"),
    lambda e: e["families"][0]["clusters"][0]["why"].append("evil"), lambda e: e["families"][0]["clusters"][0]["programs"].append("evil"),
    lambda e: e["families"][0]["clusters"][0].update(rarity=0.5)])
def test_lock_1_checks_every_field(project, tmp_path, change):
    made = make(tmp_path)
    export.check_text(made, set(), SCORES)
    change(made)
    with pytest.raises(SystemExit) as stop:
        export.check_text(made, set(), SCORES)
    assert "evil" not in str(stop.value)


@pytest.mark.parametrize("kind, text", [
    ("URL", "ftp://x"), ("URL", "www."), ("defanged link", "evil[.]example"), ("defanged link", "hxxp"), ("IPv4 address", "10.20.30.40"),
    ("IPv6 address", "2001:db8::1"), ("IPv6 address", "fe80:0:0:1"), ("email or login", "me@evil"), ("domain or file name", "evil.sh"),
    ("SSH or private key", "ssh-rsa"), ("file hash or internal ID", "0123456789abcdef"), ("long mixed string", "QWxhZGRpbjpvcGVuIHNlc2FtZQ")])
def test_each_pattern_works_alone(kind, text):
    assert export.find_leaks(f"cd {text};", set()) == [kind]


def test_raw_values_cover_the_artefacts_and_file_names(project, tmp_path):
    assert {"evil.example", "a" * 64, "second.example", "logfile_one"} <= export.raw_values(tmp_path / "threatloom.duckdb")


def test_a_clean_export_is_written(project, tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(evaluate, "scored", lambda: SCORES)
    export.main(["words"])
    export.main(["export"])
    text = (tmp_path / "export" / "demo.json").read_text(encoding="utf-8")
    assert "alpha" not in text and "evil" not in text and "0 leaks" in capsys.readouterr().out


# The owner's approval

def test_a_changed_export_is_not_approved(tmp_path):
    file = tmp_path / "demo.json"
    file.write_text("[1]", encoding="utf-8")
    assert not export.is_approved(file)
    export.approve(file)
    assert export.is_approved(file)
    file.write_text("[2]", encoding="utf-8")
    assert not export.is_approved(file)


def read_sheet(folder):
    export.sheet(folder / "demo.json")
    return (folder / "check.txt").read_text(encoding="utf-8"), [f.read_text(encoding="utf-8") for f in sorted(folder.glob("check_scripts_*.txt"))]


def save(folder, made):
    (folder / "demo.json").write_text(json.dumps(made), encoding="utf-8")


def squeeze(text):
    return "".join(text.split())


def test_the_sheet_shows_every_string(project, tmp_path):
    made = make(tmp_path, {"alpha", "bravo", "charlie", "-q"})
    save(tmp_path, made)
    main, batches = read_sheet(tmp_path)
    scripts = {c["script"] for f in made["families"] for c in f["clusters"]}
    assert all(line in main for line in export._strings(made) - scripts)
    shown = squeeze("".join(line[2:] for line in "\n".join(batches).splitlines() if line[:2] in ("> ", "  ")))
    assert scripts and all(squeeze(s) in shown for s in scripts)


def test_numbered_names_are_shown_once_with_a_count(tmp_path):
    save(tmp_path, {"groups": [{"id": f"G{n:03}", "pieces": [{"name": "Host 1"}, {"name": f"Host {m}"}]} for n, m in ((1, 2), (2, 3), (3, 3))]})
    main, _ = read_sheet(tmp_path)
    assert "G001 to G003, none missing (3 different, used 3 times)" in main and "Host 1 to Host 3, none missing (3 different, used 6 times)" in main
    assert "G002" not in main


def test_a_gap_in_the_numbers_is_never_glossed_over(tmp_path):
    save(tmp_path, {"groups": [{"id": "G001"}, {"id": "G002"}, {"id": "G004"}]})
    main, _ = read_sheet(tmp_path)
    assert all(name in main for name in ("G001", "G002", "G004")) and "none missing" not in main


@pytest.mark.parametrize("made, text, why", [
    ({"surprise": {"deep": "odd"}}, "odd", "not a type"), ({"limits": [["caf\u00e9"]]}, "caf\u00e9", "plain English letters"),
    ({"limits": [["a\u202eb"]]}, "a\\u202eb", "plain English letters"), ({"limits": [["see https://x"]]}, "see https://x", "link"),
    ({"families": [{"clusters": [{"id": "C001", "script": "cd [cut]"}]}]}, "C001", "cut"),
    ({"families": [{"clusters": [{"id": "C001", "script": "cd [hidden] [hidden]"}]}]}, "C001", "half"),
    ({"families": [{"clusters": [{"id": "C001", "script": "echo password: x"}]}]}, "password:", "password"),
    ({"families": [{"clusters": [{"id": "C001", "script": "echo " + "ab:" * 9}]}]}, "ab:" * 9, "long")])
def test_unusual_things_are_at_the_top_with_the_reason(tmp_path, made, text, why):
    save(tmp_path, made)
    main, _ = read_sheet(tmp_path)
    top = main[main.index("1. UNUSUAL"):main.index("\n2. ")]
    assert any(text in line and why in line for line in top.splitlines())


def test_every_use_of_the_word_password_is_shown_with_its_neighbours(tmp_path):
    save(tmp_path, {"families": [{"clusters": [{"id": "C001", "script": "Changing password for <user>"}, {"id": "C002", "script": "cd; echo password > /tmp"}]}]})
    main, _ = read_sheet(tmp_path)
    assert "Changing password for  <- has the word password in it, in C001." in main and "echo password >  <- has the word password in it, in C002." in main


def test_scripts_come_in_batches_of_ten_and_new_lines_are_marked(tmp_path):
    clusters = [{"id": f"C{n:03}", "script": f"cd; ls -{'a' * n}"} for n in range(1, 13)] + [{"id": "C013", "script": "cd; ls -a"}]
    save(tmp_path, {"families": [{"id": "F01", "clusters": clusters}]})
    _, (first, second) = read_sheet(tmp_path)
    assert first.count("\nC0") == 10 and second.count("\nC0") == 2
    assert "C001, C013" in first and "> cd;\n> ls -a\n" in first and "  cd;\n> ls -aa\n" in first


def test_old_batches_are_replaced(tmp_path):
    (tmp_path / "check_scripts_07.txt").write_text("old", encoding="utf-8")
    save(tmp_path, {"families": [{"id": "F01", "clusters": [{"id": "C001", "script": "cd"}]}]})
    assert len(read_sheet(tmp_path)[1]) == 1


def test_the_sheet_names_the_exact_file_it_describes(tmp_path):
    save(tmp_path, {"limits": []})
    assert export._sha(tmp_path / "demo.json") in read_sheet(tmp_path)[0]
