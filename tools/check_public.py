"""Checks that a folder holds only what may be public. Run it before every commit, push and website build.

  python tools/check_public.py                        this folder, with the leak patterns. This is what GitHub runs
  python tools/check_public.py <folder> <database>    also the real values and the whole git history, only on the owner's computer

The list is public_files.txt. Anything that is not on it fails. Prints file names and the kind of problem, never the value.
"""
import html
import os
import posixpath
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
from export import CREDIT, PATTERNS, find_leaks, is_approved, raw_values  # noqa: E402

LIST, EXPORT, APPROVAL = "public_files.txt", "export/demo.json", "export/approved.txt"
APPROVED = re.compile(r"[0-9a-f]{64}\nApproved by the owner on \d{1,2} [A-Z][a-z]{2} \d{4}\. If the file changes, it needs a new approval\.\n")
SKIPPED = {".git", ".venv", "_site", "__pycache__", ".pytest_cache", ".hypothesis"}          # but a file that git tracks in one of these still counts
DATASET = "data_all.zip"                                                                      # the name the authors published it under
REAL = "real artefact value or log file name"
# Every word in our own code looks like a domain or a long string, so those patterns are only for the export and the finished site.
RULES = {kind: PATTERNS[kind] for kind in ("IPv4 address", "IPv6 address", "email or login", "SSH or private key", "file hash or internal ID")} | {
    "defanged link": re.compile(r"hxxps?:[^\s\"',]*|[\w.-]*\w[\[({](?:\.|dot|:)[\])}]\w[\w.-]*", re.I), "private key": re.compile("-----" + "BEGIN"),
    "local path": re.compile(r"\b[a-z]:[\\/]+[\w.-]+(?:[\\/]+[\w.-]+)*|/(?:home|Users)/\w+", re.I)}
OURS = re.compile(r"\bactions/[\w-]+@[0-9a-f]{40}\b|\b\d+\+[\w-]+[@]users\.noreply\.github\.com\b|(?<![\d:])(?:[0-9]{2}:){2}[0-9]{2}(?![\d:])|^(?:tree|parent|object) [0-9a-f]{40}$", re.M)
# What GitHub adds to a commit made on its website: itself as the committer, and a signature. Only base64 counts as one, so a key can't hide in it.
SIGNED = re.compile(rb"^gpgsig(?:-sha256)? -{5}BEGIN (PGP|SSH) SIGNATURE-{5}\n(?: [\w+/=]*\n)+? -{5}END \1 SIGNATURE-{5}\n(?: \n)*", re.M)
WEBSITE = re.compile(rb"^committer GitHub <noreply[@]github\.com> ", re.M)
MADE_UP = {                                       # in our tests and code. Checked against the real values: none is one
    "8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "127.0.0.1", "10.0.0.1", "10.20.30.40", "203.0.113.9", "1.2.3.4", "1.2.3.5", "1.2.3.9", "1.2.3.77", "1.2.9.1",
    "1::2", "d::af", "d::bef", "2001:db8::1", "fe80:0:0:1", "me@evil", "u@h", "bob@a", "a@b", "ssh-rsa", "ssh-ed25519", "ecdsa-sha2", "private key",
    "0123456789abcdef", "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",                    # the hash of an empty file
    "d587611117cd02d43280b629223c186ce36d1fb85731bda0e4a8275efda2dc3f", "955235096732d9de741e8d1faf37052df59df459da29dd8263fd8ab6d0ee8d53",     # the two review locks
    "c:/private/path", "hxxp://evil[.]example", "evil[.]example", "files[.]shared", "1[.]2"}
LINK = re.compile(r'\]\(([^)\s]+)\)|(?:src|srcset|href)="([^"]+)"|^\[[^\]]+\]: *(\S+)', re.M)
HOSTED = re.compile(r"https://github\.com/Sangamesh-dev/threatloom/(?:blob|tree|raw)/[^/]+/([^#?]+)")
NAMED = re.compile(r"\bdocs/[\w./-]+|[\w./-]*\w\.(?:md|png)\b")


def listed(folder: Path) -> list[str]:
    return (folder / LIST).read_text(encoding="utf-8").split()


def git(folder: Path, *args: str) -> bytes:
    return subprocess.run(["git", *args], cwd=folder, check=True, capture_output=True).stdout


def on_disk(folder: Path) -> set[str]:
    found = set()
    for here, folders, files in os.walk(folder):
        folders[:] = [name for name in folders if name not in SKIPPED]
        found |= {(Path(here) / name).relative_to(folder).as_posix() for name in files}
    return found | (set(git(folder, "ls-files", "-z").decode().split("\0")) - {""} if (folder / ".git").exists() else set())


def leaks(text: str, raw: set[str]) -> list[str]:
    left = OURS.sub("", text)
    found = [kind for kind, rule in RULES.items() if any(match[0].lower() not in MADE_UP for match in rule.finditer(left))]
    return found + real(text, raw)


def real(text: str, raw: set[str]) -> list[str]:
    return [REAL] if REAL in find_leaks(text + "\n" + html.unescape(text), raw - {DATASET}) else []


def lost_links(name: str, text: str, names: set[str]) -> list[str]:
    """Links to anything that is not on the list. Private files need no naming here."""
    bad = False
    for url in (next(filter(None, found)) for found in LINK.findall(text)) if name.endswith((".md", ".html", ".svg")) else ():
        hosted = HOSTED.match(url)
        if hosted or not url.startswith(("https://", "#")):
            bad |= (hosted[1] if hosted else posixpath.normpath(posixpath.join(posixpath.dirname(name), url.split("#")[0]))) not in names
    if not name.startswith("tests/"):             # tests make up file names of their own
        known = {part for n in names for part in (n, posixpath.basename(n), *map(str, Path(n).parents))} | {Path(n).parent.as_posix() for n in names}
        bad |= any(word.rstrip("./") not in known and posixpath.basename(word) not in known for word in NAMED.findall(text))
    return ["links to a file that is not on the list"] if bad else []


def scan(name: str, data: bytes, names: set[str], raw: set[str]) -> list[str]:
    if name.endswith(".png"):
        return real(data.decode("latin-1"), raw)
    try:
        text = data.decode("utf-8").replace("\r\n", "\n")
    except UnicodeDecodeError:
        return ["not plain text"]
    if name == APPROVAL:
        return [] if APPROVED.fullmatch(text) else ["holds something other than the checksum, the date and the approval wording"]
    if name == EXPORT:
        for line in CREDIT:
            text = text.replace(line, "")
        return find_leaks(text, raw)
    return leaks(text, raw) + lost_links(name, text, names)


def say(name: str, kinds: list[str], raw: set[str]) -> list[str]:
    kinds = kinds + real(name, raw)
    return [f"{'(hidden name)' if REAL in real(name, raw) else name}: {', '.join(kinds)}"] if kinds else []


def inside(folder: Path, names: list[str], raw: set[str] = frozenset()) -> list[str]:
    """Every listed file is here, and its content is fit to publish."""
    found = []
    for name in names:
        file = folder / name
        if not file.is_file():
            found.append(f"{name}: on the list, but missing")
        elif name == EXPORT and not is_approved(file):
            found.append(f"{name}: not the approved file")
        else:
            found += say(name, scan(name, file.read_bytes(), set(names), raw), raw)
    return found


def problems(folder: Path, raw: set[str] = frozenset()) -> list[str]:
    names = listed(folder)
    return [line for name in sorted(on_disk(folder) - set(names)) for line in say(name, ["not on the list"], raw)] + inside(folder, names, raw)


def unsigned(commit: bytes) -> bytes:
    """The commit without those two. Only its header is touched, never the message."""
    header, gap, message = commit.partition(b"\n\n")
    return WEBSITE.sub(b"committer ", SIGNED.sub(b"", header + b"\n", count=1), count=1) + gap[1:] + message


def history(folder: Path, raw: set[str]) -> list[str]:
    """Every object git still holds, also ones that no commit uses any more."""
    names = set(listed(folder))
    paths = dict(line.split(" ", 1) for line in git(folder, "rev-list", "--objects", "--all").decode().splitlines() if " " in line)
    found = []
    for line in git(folder, "cat-file", "--batch-all-objects", "--batch-check=%(objectname) %(objecttype)").decode().splitlines():
        key, kind = line.split()
        if kind == "tree":
            continue
        name, data = paths.get(key, f"{kind} {key[:8]}"), git(folder, "cat-file", kind, key)
        found += say(name, (["not on the list"] if kind == "blob" and name not in names else []) + scan(name, unsigned(data) if kind == "commit" else data, names, raw), raw)
    return found


def main(argv: list[str]) -> None:
    folder = Path(argv[0]) if argv else ROOT
    raw = raw_values(Path(argv[1])) if len(argv) > 1 else set()
    found = problems(folder, raw) + (history(folder, raw) if raw else [])
    if found:
        sys.exit("\n".join(found))
    print(f"{len(listed(folder))} files, 0 problems" + (f", also with {len(raw):,} real values and in the whole git history" if raw else ""))


if __name__ == "__main__":
    main(sys.argv[1:])
