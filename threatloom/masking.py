"""Mask commands into templates and pull out artefacts. Rules ported from datacheck/, Milestone 1."""
import bisect
import functools
import ipaddress
import re

RULES_VERSION = "m2.9"

# A key is an SSH key type, whitespace, the key itself, then its comment. The echo rules hide
# text piped into passwd or a shell. Both are scanned in pieces: as single patterns, one crafted
# command could keep them busy for over 20 seconds.
KEY_TYPE = re.compile(r"ssh-(?:rsa|dss|ed25519)(?=\s)|ecdsa-sha2-(?=\S)")
KEY_BODY = re.compile(r"\s+(AAAA[0-9A-Za-z+/=]{20,})[^\"'\n;|&>]*")
WORD = re.compile(r"\S+")
ECHO_OPEN = re.compile(r"echo\s+(?:-e\s+)?([\"'])")
ECHO_CLOSE = re.compile(r"([\"'])\s*\|\s*(?:sudo\s+)?(passwd|chpasswd|bash|sh)\b")
BARE_KEY = re.compile(r"AAAA[0-9A-Za-z+/=]{40,}")
URL = re.compile(r"(?:https?|ftp|tftp)://[^\s\"'`;|&<>\\)]+", re.I)
IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
# Finding the names of downloaded files.
DOWNLOADER = re.compile(r"\b(?:wget|curl|tftp|ftpget)\b")
SAVE_AS = ("-O", "-o", "--output", "--output-document", ">", ">>", "-r", "-l", "get")
WEB_FILE = re.compile(r"(?:(?:https?|ftp|tftp)://[^/\s]+|[\w-]+(?:\.[\w-]+)+(?::\d+)?)/([^\s?#]*)", re.I)
# Words that run the word after them.
WRAPPERS = ("sudo", "nohup", "busybox", "then", "do", "else", "exec", "env")
NAME = re.compile(r"<\w+>|[^\s;|&<>\"'()`/=,:\[\]{}]+")
# Passwords given as an option or a here-string. SECRET is one shell word, quotes included, even if a quote is left open.
SECRET = r"""(?:(?:"[^"]*"|'[^']*'|\\.|[^\s;|&<>"'\\)`])+|["']\S*)"""
OPTION_PASSWORD = re.compile(rf"(\bsshpass\s+(?:-v\s+)?-p\s*|\bchpasswd(?:\s+-\w+)*\s*<<<\s*"
                             rf"|\bopenssl\s+passwd(?:\s+-(?:(?:salt|in|out|rand)\s+\S+|(?!(?:salt|in|out|rand)\b)\w+))*\s+(?!-)){SECRET}")
CURL_USER = re.compile(rf"(?P<end>[;|&\n])|(?P<curl>\bcurl\b)|(?<=\s)(?P<option>-[sSkLfiv]*u\s*|--user(?:=|\s+)){SECRET}")
# A login passed to a script that is piped into a shell: a port, then two or more words.
SCRIPT_LOGIN = re.compile(rf"(\b(?:ba)?sh[ \t]+-s[ \t]+--[ \t]+\d+)(?:[ \t]+(?!-){SECRET}){{2,}}")
# sudo reads the password from the pipe only with -S. The options before -S are skipped, some with a value.
SUDO_PASSWORD = re.compile(rf"(\b(?:echo|printf)[ \t]+(?:-\w+[ \t]+)*){SECRET}(?=\s*\|\s*sudo(?:[ \t]+(?:-[ugph][ \t]+[^\s|;&-][^\s|;&]*|-[^\s|;&]+))*?"
                           r"[ \t]+(?:-[A-Za-z]*S[A-Za-z]*|--stdin)(?![\w-]))")
# The user name in what the passwd program prints. It changes per victim, so it would make one script look like many.
PASSWD_PROMPT = re.compile(r"\b([Cc]hanging password for (?:user )?)[^\s\"';|&<>]+?(?=\.?(?:[\s\"';|&<>]|$))")
# Shared public services: seeing one says nothing about who is behind a session.
COMMON_HOSTS = ("github.com", "githubusercontent.com", "gitlab.com", "ipinfo.io", "ifconfig.me",
    "icanhazip.com", "ipify.org", "ip-api.com", "google.com", "pastebin.com", "transfer.sh",
    "speedtest.net", "cloudflare.com", "bing.com", "ubuntu.com", "debian.org", "example.com",
    "ident.me", "discordapp.com", "discord.com", "dropbox.com", "bit.ly", "checkip.amazonaws.com", "ip.sb", "myip.com", "ipecho.net", "baidu.com")
# Hash of an empty file.
EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _cached(rule):
    """Remember results for ordinary commands only. Caching huge ones could fill the memory."""
    cached = functools.lru_cache(maxsize=4_096)(rule)

    @functools.wraps(rule)
    def run(text):
        return cached(text) if len(text) <= 8_192 else rule(text)
    return run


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


def _keys(text):
    """Yield (start, end, key) for each SSH key."""
    pos, failed = 0, 0                      # failed: end of a word already known not to lead to a key
    while m := KEY_TYPE.search(text, pos):
        pos = end = m.end()
        if m[0] == "ecdsa-sha2-":
            if end < failed:
                continue
            end = WORD.match(text, end).end()
        if k := KEY_BODY.match(text, end):
            yield m.start(), k.end(), k[1]
            pos = k.end()
        else:
            failed = end


def _mask_keys(text):
    out, last = [], 0
    for start, end, _ in _keys(text):
        out += text[last:start], "<key>"
        last = end
    return "".join(out) + text[last:]


def _mask_echo(text):
    closers = {"'": [], '"': []}
    for m in ECHO_CLOSE.finditer(text):
        closers[m[1]].append(m)
    out, last, pos, newline = [], 0, 0, -1
    while m := ECHO_OPEN.search(text, pos):
        pos, found = m.end(), closers[m[1]]
        if newline < pos:
            newline = text.find("\n", pos)
            newline = len(text) if newline < 0 else newline
        i = bisect.bisect_left(found, pos, key=lambda c: c.start())
        if i < len(found) and found[i].start() <= newline:      # opened and closed on one line
            out += text[last:m.start()], "echo <in>|", found[i][2]
            last = pos = found[i].end()
    return "".join(out) + text[last:]


def _mask_passwords(text):
    in_curl = False

    def hide(m):
        nonlocal in_curl
        if m["option"]:
            return m["option"] + "<in>" if in_curl else m[0]
        in_curl = bool(m["curl"])
        return m[0]
    for rule, shown in ((OPTION_PASSWORD, r"\1<in>"), (SCRIPT_LOGIN, r"\1 <in>"), (SUDO_PASSWORD, r"\1<in>")):
        text = rule.sub(shown, text)
    return CURL_USER.sub(hide, text)


def _download_names(text):
    """Names of the files a command downloads."""
    names = set()
    for part in re.split(r"[;\n|&]+", text) if DOWNLOADER.search(text) else ():
        words = [w.strip("\"'`()") for w in re.sub(r"(>+)", r" \1 ", part).split()]
        at = next((i for i, w in enumerate(words) if DOWNLOADER.fullmatch(w.rsplit("/", 1)[-1])), None)
        if at is None:
            continue
        tool, args = words[at].rsplit("/", 1)[-1], words[at + 1:]
        found = [b for a, b in zip(args, args[1:]) if a in SAVE_AS]
        if tool == "ftpget":                    # ftpget [options] host local-name remote-name
            found += [b for a, b in zip(["", *args], args) if not b.startswith("-") and a not in ("-u", "-p", "-P")][1:]
        elif tool != "tftp":
            found += [m[1] for m in map(WEB_FILE.match, args) if m]
        names.update(f.rsplit("/", 1)[-1] for f in found if not f.startswith(("-", "/dev/null")))
    return {n for n in names if "$" not in n and any(c.isalpha() for c in n)}


def _mask_names(text, names):
    """Hide these names where they are used as files, but not where a program of that name is called."""
    if not names:
        return text
    out, last, end, before, called = [], 0, 0, "", True
    for m in NAME.finditer(text):
        gap = text[end:m.start()]
        called = any(c in gap for c in ";|&\n(`") or (called and (not before or before in WRAPPERS))
        system = gap == "/" and before in ("bin", "sbin")
        if m[0] in names and not called and not system:
            out += text[last:m.start()], "<file>"
            last = m.end()
        before, end = m[0], m.end()
    return "".join(out) + text[last:]


@_cached
def artefacts(text):
    """Rare-artefact candidates in command text, as (kind, value) pairs."""
    out = {("key", key) for _, _, key in _keys(text)}
    out |= {("key", m) for m in BARE_KEY.findall(text)}
    for u in URL.findall(text):
        h = _host(u)
        if "." not in h or _common(h) or (IPV4.fullmatch(h) and not _public_ip(h)):
            continue
        out.add(("host", h))
    out |= {("host", i) for i in IPV4.findall(text) if _public_ip(i)}
    return frozenset(out)


def _mask(text):
    """Hide label artefacts and per-victim values. Line breaks stay, because they separate commands."""
    t = _mask_keys(_mask_passwords(PASSWD_PROMPT.sub(r"\1<user>", text)))
    t = BARE_KEY.sub("<key>", t)
    t = URL.sub("<url>", t)
    t = IPV4.sub("<ip>", t)
    t = _mask_echo(t)
    t = re.sub(r"echo\s+[^\s|]+\s*\|\s*(passwd|chpasswd)\b", r"echo <in>|\1", t)
    # Random drop names would make one script look like many templates.
    t = re.sub(r"(/tmp|/var/tmp|/dev/shm|/var/run|/run)/[^\s;|&<>\"')\]]+", r"\1/<file>", t)
    t = _mask_names(t, _download_names(text))
    t = re.sub(r"[A-Za-z0-9+/=_-]{24,}", "<blob>", t)
    return re.sub(r"\d+", "0", t)


@_cached
def template(text):
    """Masked command text on one line."""
    return re.sub(r"\s+", " ", _mask(text)).strip()


@_cached
def skeleton(text):
    """Only the programs called, in every command, in order, with repeats collapsed. The strictest view of variety."""
    out = []
    for part in re.split(r"[;\n|&]+", _mask(text)):
        w = part.split()
        if w and (not out or out[-1] != w[0]):
            out.append(re.sub(r"^\./.*", "<run>", w[0]))
    return " ".join(out)
