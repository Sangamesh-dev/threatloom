#!/usr/bin/env python3
"""ThreatLoom Milestone 1 data check: count usable evidence groups.

Read-only profiler, standard library only. It never fetches, runs or decodes
anything found in the logs, and prints aggregate counts only.

  python profile_dataset.py srds-raw  <folder with ssh_*.json>
  python profile_dataset.py srds-sess <sessions .jsonl>
  python profile_dataset.py cowrie    <file, folder or data_all.zip> [--max-files N]

A "usable group" has 2+ source IPs and 2+ masked command templates.
Artefacts seen in the same command group are merged first, so one campaign with
five URLs counts once. Three counts are given, each stricter than the last:
  A  artefacts merged when they occur together
  B  A, and also merged when they share a source IP
  C  B, and also merged when they share an identical masked template
"_skeleton" counts need 2+ different sequences of programs, not just 2+ templates.

Pool datasets, so an artefact seen in both counts once, by repeating KIND PATH:
  python profile_dataset.py srds-raw A srds-sess B
"""
import argparse, collections, functools, glob, gzip, hashlib, io, ipaddress
import json, os, re, sys, zipfile

KEY = re.compile(r"(?:ssh-(?:rsa|dss|ed25519)|ecdsa-sha2-\S+)\s+(AAAA[0-9A-Za-z+/=]{20,})([^\"'\n;|&>]*)")
BARE_KEY = re.compile(r"AAAA[0-9A-Za-z+/=]{40,}")
URL = re.compile(r"(?:https?|ftp|tftp)://[^\s\"'`;|&<>\\)]+", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
SHA = re.compile(r"^[0-9a-f]{64}$")
# Shared public services: seeing one says nothing about who is behind a session.
COMMON_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "ipinfo.io", "ifconfig.me",
    "icanhazip.com", "ipify.org", "ip-api.com", "google.com", "pastebin.com", "transfer.sh",
    "speedtest.net", "cloudflare.com", "bing.com", "ubuntu.com", "debian.org", "example.com",
    "ident.me", "discordapp.com", "discord.com", "dropbox.com", "bit.ly", "checkip.amazonaws.com", "ip.sb", "myip.com", "ipecho.net", "baidu.com")
# Hash of an empty file.
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _public_ip(s):
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global and s not in ("8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9")


def _host(url):
    h = url.split("://", 1)[1].split("/", 1)[0].rsplit("@", 1)[-1].split(":")[0]
    return h.lower().strip(".")


def _common(host):
    return any(host == c or host.endswith("." + c) for c in COMMON_HOSTS)


@functools.lru_cache(maxsize=200_000)
def artefacts(text):
    """Rare-artefact candidates in command text, as (kind, value) pairs."""
    out = {("key", m.group(1)) for m in KEY.finditer(text)}
    out |= {("key", m) for m in BARE_KEY.findall(text)}
    for u in URL.findall(text):
        h = _host(u)
        if "." not in h or _common(h) or (IPV4.fullmatch(h) and not _public_ip(h)):
            continue
        out.add(("host", h))
    out |= {("host", i) for i in IPV4.findall(text) if _public_ip(i)}
    return frozenset(out)


@functools.lru_cache(maxsize=200_000)
def template(text):
    """Command text with label artefacts and per-victim values hidden."""
    t = KEY.sub("<key>", text)
    t = BARE_KEY.sub("<key>", t)
    t = URL.sub("<url>", t)
    t = IPV4.sub("<ip>", t)
    t = re.sub(r"echo\s+(-e\s+)?([\"']).*?\2\s*\|\s*(sudo\s+)?(passwd|chpasswd|bash|sh)\b", r"echo <in>|\4", t)
    t = re.sub(r"echo\s+[^\s|]+\s*\|\s*(passwd|chpasswd)\b", r"echo <in>|\1", t)
    # Random drop names would make one script look like many templates.
    t = re.sub(r"(/tmp|/var/tmp|/dev/shm|/var/run|/run)/[^\s;|&<>\"')\]]+", r"\1/<file>", t)
    t = re.sub(r"[A-Za-z0-9+/=_-]{24,}", "<blob>", t)
    t = re.sub(r"\d+", "0", t)
    return re.sub(r"\s+", " ", t).strip()


@functools.lru_cache(maxsize=200_000)
def skeleton(text):
    """Only the programs called, in order, with repeats collapsed. The strictest view of variety."""
    out = []
    for part in re.split(r"[;\n|&]+", template(text)):
        w = part.split()
        if w and (not out or out[-1] != w[0]):
            out.append(re.sub(r"^\./.*", "<run>", w[0]))
    return " ".join(out)


def _h(s):
    return hashlib.blake2b(s.encode("utf-8", "replace"), digest_size=8).digest()


class Counter:
    def __init__(self):
        self.stats = collections.Counter()
        self.ips, self.cmd_ips = set(), set()
        self.tmpl = collections.Counter()
        self.units = set()          # (ip, template, skeleton, artefacts)
        self.days = set()

    def add(self, ip, commands, extra=()):
        text = "\n".join(commands)
        if not text.strip():
            return
        ip, t, k = _h(ip), _h(template(text)), _h(skeleton(text))
        self.stats["command_groups"] += 1
        self.cmd_ips.add(ip)
        self.tmpl[t] += 1
        a = artefacts(text) | frozenset(extra)
        if a:
            self.stats["groups_with_artefact"] += 1
            self.units.add((ip, t, k, a))

    def _groups(self, by_ip=False, by_template=False, strict=False):
        parent = {}
        def find(x):
            parent.setdefault(x, x)
            while parent[x] != x:
                parent[x] = parent[parent[x]]
                x = parent[x]
            return x
        for ip, t, _, a in self.units:
            nodes = list(a) + ([("ip", ip)] if by_ip else []) + ([("t", t)] if by_template else [])
            for n in nodes[1:]:
                parent[find(n)] = find(nodes[0])
            find(nodes[0])
        g = collections.defaultdict(lambda: (set(), set(), set()))
        for ip, t, k, a in self.units:
            i, tt, aa = g[find(next(iter(a)))]
            i.add(ip); tt.add(k if strict else t); aa.update(a)
        return list(g.values())

    def usable(self, by_ip=False, by_template=False, strict=False):
        rows = [(len(i), len(t), len(a), dict(collections.Counter(k for k, _ in a)))
                for i, t, a in self._groups(by_ip, by_template, strict)]
        good = sorted((r for r in rows if r[0] >= 2 and r[1] >= 2), key=lambda r: -r[0])
        return {"all": len(rows), "two_ips": sum(r[0] >= 2 for r in rows), "usable": len(good), "sizes": good}

    def absorbed(self, by_ip, by_template):
        """Safeguard: how many loose usable groups end up in one merged group.

        in_largest is the merged group with most IPs, in_fullest the one with most loose groups.
        """
        merged = sorted(self._groups(by_ip, by_template), key=lambda g: -len(g[0]))
        owner = {x: n for n, (_, _, arts) in enumerate(merged) for x in arts}
        n = collections.Counter(owner[next(iter(arts))] for i, t, arts in self._groups()
                                if len(i) >= 2 and len(t) >= 2)
        return {"loose_usable": sum(n.values()), "in_largest": n[0], "in_fullest": max(n.values(), default=0)}

    def report(self):
        n = sum(self.tmpl.values()) or 1
        top = [v for _, v in self.tmpl.most_common(5)]
        a, b, c = self.usable(), self.usable(True), self.usable(True, True)
        return {**self.stats, "source_ips": len(self.ips | self.cmd_ips), "command_ips": len(self.cmd_ips),
                "days": len(self.days), "templates": len(self.tmpl), "top5_share": round(sum(top) / n, 3),
                "artefact_groups": a["all"], "with_2_ips": a["two_ips"],
                "usable_A": a["usable"], "usable_B": b["usable"], "usable_C": c["usable"],
                "usable_A_skeleton": self.usable(strict=True)["usable"],
                "usable_C_skeleton": self.usable(True, True, True)["usable"],
                "absorbed_C": self.absorbed(True, True),
                "absorbed_ip_only": self.absorbed(True, False),
                "absorbed_template_only": self.absorbed(False, True),
                "A_groups[ips,templates,artefacts,kinds]": a["sizes"][:25],
                "C_groups[ips,templates,artefacts,kinds]": c["sizes"][:10]}


def srds_raw(path, c, max_files=None):
    """2024 single-sensor logs. No session id in most rows: group by file, IP and port."""
    for f in sorted(glob.glob(os.path.join(path, "ssh_*.json")))[:max_files]:
        units, last = {}, None
        with open(f, errors="replace") as fh:
            for line in fh:
                if line == last:            # exact consecutive duplicate rows
                    c.stats["duplicate_rows"] += 1
                    continue
                last = line
                try:
                    d = json.loads(line)
                    ip, port, info, msg = d["src_host"], d["src_port"], d["info"], d["tshark"]
                except (ValueError, KeyError, TypeError):
                    c.stats["bad_rows"] += 1
                    continue
                c.stats["events"] += 1
                c.days.add(d.get("timestamp", "")[:10])
                c.ips.add(_h(ip))
                if info == "command.input":
                    units.setdefault((ip, port), []).append(msg)
        for (ip, _), cmds in units.items():
            c.add(ip, cmds)


def srds_sess(path, c, max_files=None):
    """Processed sessions: one row holds all the commands of one IP."""
    with open(path, errors="replace") as fh:
        for line in fh:
            d = json.loads(line)
            c.stats["events"] += 1
            c.add(d["src_ip"], [x for x in d["commands"] if x])


def _streams(path, max_files):
    if zipfile.is_zipfile(path):
        with zipfile.ZipFile(path) as z:
            names = sorted(n for n in z.namelist() if re.search(r"\.(json|jsonl|ndjson)(\.gz)?$", n))
            step = max(1, len(names) // max_files) if max_files else 1
            for n in names[::step][:max_files]:
                raw = z.open(n)
                yield io.TextIOWrapper(gzip.open(raw) if n.endswith(".gz") else raw, errors="replace")
        return
    files = [path] if os.path.isfile(path) else sorted(
        f for f in glob.glob(os.path.join(path, "**", "*"), recursive=True) if re.search(r"\.json(l)?(\.gz)?$", f))
    step = max(1, len(files) // max_files) if max_files else 1
    for f in files[::step][:max_files]:
        yield (gzip.open(f, "rt", errors="replace") if f.endswith(".gz") else open(f, errors="replace"))


def cowrie(path, c, max_files=None):
    """Standard Cowrie JSON lines, including the 160-sensor data_all.zip."""
    for fh in _streams(path, max_files):
        c.stats["files"] += 1
        sess = {}
        for line in fh:
            try:
                d = json.loads(line)
                if not isinstance(d, dict):
                    raise ValueError("not an object")
                sid, ip = (d.get("honeypot_ip") or d.get("sensor"), d["session"]), d["src_ip"]
            except (ValueError, KeyError, TypeError):
                c.stats["bad_rows"] += 1
                continue
            c.stats["events"] += 1
            c.days.add(str(d.get("ts") or d.get("timestamp") or "")[:10])
            c.ips.add(_h(ip))
            e = (d.get("eventid") or "").removeprefix("cowrie.")
            if e == "command.input":
                sess.setdefault(sid, (ip, [], set()))[1].append(d.get("input") or "")
            elif e in ("session.file_download", "session.file_upload"):
                s = sess.setdefault(sid, (ip, [], set()))
                h = (d.get("shasum") or "").lower()
                if SHA.match(h) and h != EMPTY:
                    s[2].add(("hash", h))
        for ip, cmds, extra in sess.values():
            c.add(ip, cmds, extra)


READERS = {"srds-raw": srds_raw, "srds-sess": srds_sess, "cowrie": cowrie}

if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pairs", nargs="+", metavar="KIND PATH", help="kinds: " + ", ".join(READERS))
    p.add_argument("--max-files", type=int, help="read only N files per dataset, spread evenly")
    a = p.parse_args()
    if len(a.pairs) % 2:
        p.error("give KIND PATH pairs")
    c = Counter()
    for kind, path in zip(a.pairs[::2], a.pairs[1::2]):
        if kind not in READERS or not os.path.exists(path):
            p.error(f"unknown kind or missing path: {kind} {path}")
        READERS[kind](path, c, a.max_files)
    json.dump(c.report(), sys.stdout, indent=1)
    print()
