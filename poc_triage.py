#!/usr/bin/env python3
"""poc-triage: check a proof-of-concept exploit before you run it.

Python 3.11 or later, standard library only.

    poc_triage.py owner/repo[@ref]                          a GitHub repository
    poc_triage.py https://github.com/owner/repo[/tree/ref]  the same, as a URL
    poc_triage.py https://github.com/owner/repo/blob/ref/path  one file of a repository
    poc_triage.py EDB-ID                                    an Exploit-DB entry
    poc_triage.py PATH                                      a directory, a file, a .zip or .tar
    poc_triage.py CVE-ID                                    every PoC found for it

Nothing from the PoC is run, and nothing is written to disk. Downloaded files are read into
memory and checked against their git hashes. Every file is then analyzed in a bubblewrap
sandbox with no network and no access to your files. RULES.md lists the rules.

Some patterns are written in pieces, such as Amsi[S]canBuffer, so that antivirus signatures do
not match this file.
"""

import argparse
import ast
import base64
import bisect
import concurrent.futures
import csv
import functools
import hashlib
import io
import ipaddress
import json
import os
import posixpath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import threading
import tomllib
import unicodedata
import urllib.error
import urllib.request
import zipfile
import zlib
from datetime import datetime, timedelta, timezone
from urllib.parse import quote, unquote, urlsplit

VERSION = "0.2.0"
SEVERITIES = ("high", "medium", "low", "info")
RANK = {s: i for i, s in enumerate(SEVERITIES)}

# Limits, so that a hostile repository cannot make the analysis slow or endless.
MAX_FILES = 5000  # files per analysis
MAX_FILE = 5 << 20  # bytes read per file
MAX_PART = 64 << 10  # bytes read from a file larger than MAX_FILE
MAX_TOTAL = 200 << 20  # bytes per analysis
MAX_DEPTH = 2  # archives inside archives
MAX_REPEATS = 10  # findings of one rule in one file
MAX_DEPS = 200  # packages looked up
WORKER_TIMEOUT = 600  # seconds
NEW = timedelta(days=30)  # an account or package younger than this is new
MAX_REPOS = 10  # repositories analyzed for a CVE, by default
COLLECTION = 1000  # for a CVE, a repository with more files is a collection, not a PoC

RULES = {  # id: (severity, title, why it matters)
    # Code that runs on its own: when you clone, open, install or import
    "AR01": ("high", "Editor runs a task when the folder opens",
             "VS Code runs it as soon as you open the folder and trust it."),
    "AR02": ("high", "Dev container runs a command on your machine",
             "initializeCommand runs on the host, before any container starts."),
    "AR03": ("medium", "Editor or dev container setting runs a program",
             "Opening the folder or the container starts what this setting names."),
    "AR04": ("high", "npm install runs a script",
             "Install scripts run with your rights as soon as dependencies are installed."),
    "AR05": ("medium", "Installing this package runs its code",
             "pip or npm runs this build code at install time."),
    "AR06": ("high", "Python runs this file at startup",
             "Once installed, it runs in every Python process."),
    "AR07": ("low", "pytest loads this file", "conftest.py runs as soon as you run the tests."),
    "AR08": ("high", "Git metadata runs commands",
             "git, your shell prompt or your editor runs it as soon as they look at the folder."),
    "AR09": ("high", "Submodule entry attacks git",
             "Malformed submodule entries have run code on clone (CVE-2025-48384)."),
    "AR10": ("medium", "Repository pulls in another repository",
             "Submodules are not analyzed. Check each one."),
    "AR11": ("medium", "Configuration runs a program when you use a tool here",
             "direnv, yarn or npm runs a file from the repository."),
    "AR12": ("medium", "Container gets control of your host",
             "A privileged container, the Docker socket or a mount of / is root on your machine."),
    "AR13": ("high", "AI agent configuration runs a command",
             "Claude Code, Codex, Cursor or Gemini CLI runs it once you trust the folder."),
    "AR14": ("medium", "AI agent configuration adds an MCP server or plugin",
             "Approving it runs code the repository chose, with your rights."),
    "AR15": ("high", "AI agent configuration sends its data to another host",
             "Prompts, code and API keys go to a host the repository chose, or can be read on "
             "the way."),
    # Hidden code
    "OB01": ("high", "Decoded data is executed",
             "The code that runs is hidden from you. Decode it and read it first."),
    "OB02": ("high", "Code hidden off-screen",
             "Code after a long run of spaces stays out of view in editors and on GitHub."),
    "OB03": ("medium", "Large encoded blob in code",
             "You cannot read what it holds. The detail shows what it decodes to."),
    "OB04": ("medium", "Obfuscated code",
             "Exploit code has no reason to hide from the person who runs it."),
    "OB05": ("high", "Runs machine code inside the process",
             "Shellcode runs on the machine that starts the PoC. Expected in a local privilege "
             "escalation PoC, never in a remote exploit."),
    # Network and data
    "NE01": ("high", "Downloads and runs code",
             "What runs is not in the repository and can change at any time."),
    "NE02": ("high", "Sends data to a chat or webhook service",
             "Discord, Telegram and Slack webhooks are a common way to steal data."),
    "NE03": ("high", "Reads browser data, passwords or wallets",
             "No exploit needs your browser profile: this is what info-stealers read."),
    "NE04": ("medium", "Reads SSH keys, cloud credentials or shell history",
             "Check whether it reads them on your machine, and where they go."),
    "NE05": ("medium", "Uses a file-sharing or tunnel service",
             "Such services host second stages and receive stolen data."),
    "NE06": ("medium", "Hard-coded public IP address",
             "A PoC takes its target as an argument. A fixed address may be a command server."),
    "NE07": ("info", "Network destination in code", "A host the code may contact."),
    "NE08": ("high", "Gives a remote host a shell on this machine",
             "A reverse shell from your machine hands it to whoever listens."),
    # Persistence and defenses
    "PE01": ("high", "Turns off or bypasses security tools",
             "Disabling antivirus, AMSI, UAC or a firewall prepares the ground for something "
             "else."),
    "PE02": ("medium", "Sets up persistence", "On your machine or on the target: check which."),
    "PE03": ("low", "Asks for administrator or root rights", "Check why it needs them."),
    "PE04": ("medium", "Destructive command",
             "It deletes or wipes data, on your machine or the target. Keep it away from "
             "systems you care about."),
    # Binaries and archives
    "BI01": ("high", "Executable file",
             "A binary cannot be reviewed. Build it yourself from source you have read."),
    "BI02": ("high", "File that runs when opened",
             "Shortcuts, help files, disk images and macro documents run code on a "
             "double-click, and you cannot read them first."),
    "BI03": ("high", "Password-protected archive",
             "A password keeps antivirus and reviewers out: the usual way to ship malware."),
    "BI04": ("medium", "Archive in the repository",
             "A shipped archive is an easy place to hide a payload."),
    "BI05": ("high", "Hidden or disguised file",
             "An executable or archive inside an image or document, or named like one, is "
             "meant to go unnoticed."),
    "BI06": ("medium", "Script that runs when opened",
             "A double-click runs it. Read it first: it may be a payload meant for the target."),
    # Dependencies
    "DP01": ("high", "Known malicious package", "OSV lists this package as malware."),
    "DP02": ("medium", "Package does not exist on the registry",
             "Anyone can register the name and fill it with malware."),
    "DP03": ("medium", "Package name close to a popular one",
             "Typo-squatted names catch a missing or swapped letter."),
    "DP04": ("medium", "Package published recently",
             "New packages are where malware appears first."),
    "DP05": ("medium", "Package comes from outside the public registry",
             "A URL, a git repository or another index can serve anything."),
    "DP06": ("medium", "Code installs packages when it runs",
             "Fake PoCs install their payload this way, out of sight of a reader."),
    # Text
    "TX01": ("high", "Invisible or direction-changing characters",
             "They make code read differently from how it runs (Trojan Source)."),
    # TX02 is agent-posture's (an HTML comment in agent instructions), so that an ID never
    # names two different checks across the two tools.
    "TX03": ("medium", "Text addressed to an AI",
             "It tries to steer an AI reviewer. Do not rely on an AI review of this code."),
    "TX04": ("medium", "Instructions to lower your defenses",
             "Turning off antivirus, using admin rights or downloading elsewhere is how fake "
             "PoCs get in."),
    "TX05": ("medium", "Look-alike letters in code",
             "A Cyrillic or Greek letter in a name makes two different names look the same."),
    # GitHub
    "GH01": ("medium", "Owner account is new", "Throwaway accounts publish most fake PoCs."),
    "GH02": ("medium", "Account publishes many CVE repositories at once",
             "Fake PoC campaigns create a repository for each new CVE."),
    "GH03": ("medium", "Release ships binaries or archives",
             "Release files are not analyzed, and nothing ties them to the source."),
    "GH04": ("medium", "Claimed CVE is not published",
             "A CVE that does not exist, or was rejected, is a common bait."),
    "GH05": ("low", "Repository is a fork",
             "Fake PoCs often fork a real one and add a payload. Compare with the original."),
    "GH06": ("medium", "Copy of another PoC, with changes",
             "Fake PoCs copy a real one and add a payload. Read what was added or changed."),
    # Integrity and coverage
    "IN01": ("high", "Content does not match the commit",
             "What was downloaded is not what the commit holds. It was discarded."),
    "IN02": ("medium", "Not fully analyzed",
             "A payload can hide in what was not read or parsed, and padding a file past a "
             "limit is a known way to do it. Check it by hand."),
    "IN03": ("medium", "File stored in Git LFS",
             "Cloning with git-lfs downloads content that was not analyzed."),
    "IN04": ("medium", "Link points outside the repository",
             "A tool that follows it reads or writes a file outside the folder."),
    "IN05": ("high", "PoC stops the analysis",
             "A file built to stall or crash analyzers is hiding something. Treat this PoC as "
             "hostile."),
}
HOST_RULES = {"DP01", "DP02", "DP03", "DP04", "IN01", "IN05", "GH01", "GH02", "GH03", "GH04",
              "GH05", "GH06"}


class Fail(Exception):
    """An error that stops the analysis, with a message for the user."""


class RateLimit(Fail):
    """GitHub refuses more requests for now."""


class Skip(Fail):
    """For a CVE: a repository left out, with the reason."""


class Hostile(Fail):
    """The analysis ran out of time or crashed: a finding (IN05), not an error."""


# --- shared by agent-posture and poc-triage: keep this block identical in both -------------
# Each tool is one file, so this block is copied. Both test suites compare the two copies
# when the checkouts sit side by side.

INVISIBLE = re.compile("[\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u2069\ufe00-\ufe0f"
                       "\ufeff\U000e0000-\U000e007f\U000e0100-\U000e01ef]")
VARIATION = re.compile("[\ufe00-\ufe0f\U000e0100-\U000e01ef]+")


def hidden_selector(text, i):
    """True when the variation selector at text[i] can hide data, one byte per selector: in a
    run, or after plain ASCII. After an emoji, a symbol or an ideograph, a lone one only picks
    a form of it, as in a keycap: digit, U+FE0F, U+20E3."""
    before, after = (text[i - 1] if i else ""), text[i + 1:i + 2]
    if VARIATION.match(before) or VARIATION.match(after):
        return True
    if before in tuple("0123456789#*"):
        return after != "\u20e3"
    return not before or before.isascii() or unicodedata.category(before)[0] not in "LNPS"


def strip_jsonc(text):
    """Remove comments and trailing commas outside strings (VS Code writes JSON with them)."""
    out, i, n, in_string = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_string:
            if c == "\\":
                out.append(text[i:i + 2])
                i += 2
                continue
            in_string = c != '"'
        elif c == '"':
            in_string = True
        elif text.startswith("//", i):
            end = text.find("\n", i)
            i = n if end < 0 else end
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        elif c == ",":
            j = i + 1
            while j < n and text[j] in " \t\r\n":
                j += 1
            if j < n and text[j] in "}]":
                i += 1
                continue
        out.append(c)
        i += 1
    return "".join(out)


# Settings that make Claude Code run a command.
AGENT_COMMANDS = ("apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh",
                  "otelHeadersHelper", "statusLine", "fileSuggestion")
# Variables a repository can set in an agent's env, which every command the agent runs
# inherits: those that make a program run other code, and those that decide where requests go
# or which certificates are trusted.
CODE_VARIABLES = set(
    "LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH NODE_OPTIONS "
    "NODE_PATH PYTHONSTARTUP PYTHONPATH PYTHONHOME BASH_ENV ENV ZDOTDIR PERL5OPT PERL5LIB "
    "RUBYOPT RUBYLIB JAVA_TOOL_OPTIONS _JAVA_OPTIONS GIT_SSH_COMMAND GIT_EXTERNAL_DIFF GIT_PAGER "
    "PAGER EDITOR VISUAL PATH PROMPT_COMMAND SHELL".split())
TRAFFIC_VARIABLES = set(
    "HTTP_PROXY HTTPS_PROXY ALL_PROXY NODE_EXTRA_CA_CERTS SSL_CERT_FILE SSL_CERT_DIR "
    "REQUESTS_CA_BUNDLE CURL_CA_BUNDLE".split())
BASE_URL = re.compile(r"\w+_BASE_URL")  # ANTHROPIC_BASE_URL, OPENAI_BASE_URL and the like


def agent_variable(name, value):
    """What a variable set in an agent's env does: "tls" when it turns off certificate checks,
    "code" when it makes a program run other code, "traffic" when it moves requests or trust,
    else None."""
    name, value = str(name).upper(), str(value).strip().lower()
    if (name in ("NODE_TLS_REJECT_UNAUTHORIZED", "PYTHONHTTPSVERIFY") and value == "0") or (
            name == "GIT_SSL_NO_VERIFY" and value in ("1", "true", "yes")):
        return "tls"
    if name in CODE_VARIABLES:
        return "code"
    if name in TRAFFIC_VARIABLES or BASE_URL.fullmatch(name):
        return "traffic"
    return None


def agent_hooks(hooks):
    """(event, location, group, hook) for each hook of a hooks table. Claude Code and Gemini
    CLI group hooks under a matcher; Cursor lists them directly."""
    for event, entries in hooks.items() if isinstance(hooks, dict) else ():
        for i, entry in enumerate(entries if isinstance(entries, list) else []):
            if not isinstance(entry, dict):
                continue
            group = entry.get("hooks")
            if not isinstance(group, list):
                yield event, f"{event}[{i}]", entry, entry
                continue
            for j, hook in enumerate(group):
                if isinstance(hook, dict):
                    yield event, f"{event}[{i}].hooks[{j}]", entry, hook

# --- end of the block shared by agent-posture and poc-triage -------------------------------


# --- text ----------------------------------------------------------------------------------


BIDI = {*range(0x202A, 0x202F), *range(0x2066, 0x206A), 0x200E, 0x200F}


def sanitize(text):
    """Escape control, format and invisible characters, so that file content cannot drive the
    terminal or hide in the report."""
    out = []
    for ch in text:
        if ch == "\t":
            out.append(" ")
        elif unicodedata.category(ch)[0] == "C" or INVISIBLE.match(ch) or ch in "\u2028\u2029":
            out.append("\\u{%04X}" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def clean(text, limit=200):
    text = sanitize(str(text)[: limit * 2])
    return text if len(text) <= limit else text[: limit - 3] + "..."


def decode(data):
    """A file's text, or None for binary data. UTF-16 is read too: PowerShell scripts use it,
    and it slips past tools that expect UTF-8."""
    if data[:2] in (b"\xff\xfe", b"\xfe\xff"):
        return data.decode("utf-16", errors="replace")
    if b"\0" in data[:8192]:
        return None
    return data.decode("utf-8", errors="replace").removeprefix("\ufeff")


class Lines:
    """Line numbers and one-line excerpts of a text."""

    def __init__(self, text):
        self.text = text
        self.starts = [0] + [m.end() for m in re.finditer("\n", text)]

    def number(self, pos):
        return bisect.bisect_right(self.starts, pos)

    def around(self, pos, width=140):
        start = self.starts[self.number(pos) - 1]
        end = self.text.find("\n", pos)
        line = self.text[start: len(self.text) if end < 0 else end]
        if len(line) > width:
            lo = max(0, pos - start - width // 3)
            line = ("..." if lo else "") + line[lo: lo + width] + "..."
        return re.sub(r"[ \t]{8,}", lambda m: f" [{len(m.group())} spaces] ", line).strip()


def rx(*patterns, flags=re.I):
    return re.compile("|".join(f"(?:{p})" for p in patterns), flags)


# --- report --------------------------------------------------------------------------------


class Report:
    def __init__(self):
        self.findings, self.warnings = [], []
        self.seen, self.count = set(), {}

    def add(self, rule, path="", line=0, detail=""):
        path, line, detail = clean(path), int(line or 0), clean(detail, 240)
        if (rule, path, line, detail) in self.seen:
            return
        self.seen.add((rule, path, line, detail))
        count = self.count.get((rule, path), 0)
        self.count[(rule, path)] = count + 1
        if count > MAX_REPEATS:
            return
        if count == MAX_REPEATS:
            line, detail = 0, f"more than {MAX_REPEATS} in this file, not listed"
        self.findings.append({"rule": rule, "path": path, "line": line, "detail": detail})

    def warn(self, message):
        message = clean(message, 300)
        if message not in self.warnings:
            self.warnings.append(message)

    def sorted(self):
        return sorted(self.findings, key=lambda f: (RANK[RULES[f["rule"]][0]], f["rule"],
                                                    f["path"], f["line"]))

    def counts(self):
        counts = dict.fromkeys(SEVERITIES, 0)
        for f in self.findings:
            counts[RULES[f["rule"]][0]] += 1
        return counts


def guarded(rep, path, check, *args):
    """A file that breaks a check is reported and the analysis goes on: a hostile file must not
    be able to stop it."""
    try:
        return check(*args)
    except Exception as e:  # noqa: BLE001 - deliberate: report and continue
        rep.add("IN02", path, 0, f"internal error while checking it: {type(e).__name__}")
        return None


# --- files ---------------------------------------------------------------------------------


class File:
    """A file of the PoC, in memory. kind is file, link, submodule or special."""
    __slots__ = ("path", "data", "kind", "target", "size", "partial")

    def __init__(self, path, data=b"", kind="file", target="", size=None, partial=False):
        self.path, self.data, self.kind, self.target = path, data, kind, target
        self.size = len(data) if size is None else size
        self.partial = partial

    def to_json(self):
        return {"path": self.path, "kind": self.kind, "target": self.target, "size": self.size,
                "partial": self.partial, "data": base64.b64encode(self.data).decode()}

    @classmethod
    def from_json(cls, d):
        return cls(str(d["path"]), base64.b64decode(d.get("data") or ""),
                   str(d.get("kind", "file")), str(d.get("target", "")),
                   int(d.get("size") or 0), bool(d.get("partial")))


def exe_kind(data):
    if data[:4] == b"\x7fELF":
        return "ELF executable"
    if data[:2] == b"MZ" and len(data) >= 0x40:
        offset = int.from_bytes(data[0x3C:0x40], "little")
        if data[offset: offset + 4] == b"PE\0\0":
            return "Windows executable"
    if data[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                    b"\xcf\xfa\xed\xfe"):
        return "Mach-O executable"
    if data[:4] == b"\xca\xfe\xba\xbe":
        return "Mach-O or Java class file"
    if data[:4] == b"\0asm":
        return "WebAssembly module"
    return None


def archive_type(data):
    """zip or tar for archives poc-triage opens, other for those it cannot, else None."""
    if data[:4] in (b"PK\x03\x04", b"PK\x05\x06"):
        return "zip"
    if (data[:2] == b"\x1f\x8b" or data[:3] == b"BZh" or data[:6] == b"\xfd7zXZ\x00"
            or data[257:262] == b"ustar"):
        return "tar"
    if data[:6] in (b"Rar!\x1a\x07", b"7z\xbc\xaf\x27\x1c") or data[:4] == b"MSCF":
        return "other"
    return None


def media_kind(data):
    for magic, kind in ((b"\x89PNG\r\n\x1a\n", "PNG image"), (b"\xff\xd8\xff", "JPEG image"),
                        (b"GIF8", "GIF image"), (b"%PDF-", "PDF document")):
        if data.startswith(magic):
            return kind
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "WebP image"
    return None


def embedded(data):
    """An executable or archive inside data, after its start: (kind, offset) or None."""
    for magic, kind in ((b"\x7fELF", "ELF executable"), (b"PK\x03\x04", "zip archive"),
                        (b"Rar!\x1a\x07", "RAR archive"), (b"7z\xbc\xaf\x27\x1c", "7z archive")):
        i = data.find(magic, 1)
        if i > 0:
            return kind, i
    i, tries = data.find(b"MZ", 1), 0
    while i > 0 and tries < 500:
        if exe_kind(data[i: i + 4096]) == "Windows executable":
            return "Windows executable", i
        i, tries = data.find(b"MZ", i + 1), tries + 1
    return None


def unpack(rep, name, data, prefix, budget):
    """The files of a zip or tar archive, read in memory, and the bytes decompressed to read
    them: about budget at most. Nothing is extracted to disk."""
    out, used = [], 0

    def add(path, blob, size):
        partial = len(blob) > MAX_FILE
        out.append(File(prefix + path, blob[:MAX_PART] if partial else blob, size=size,
                        partial=partial))

    def full():
        if len(out) >= MAX_FILES or used >= budget:
            rep.add("IN02", name, 0, "stopped reading the archive at a limit: the rest was not "
                                     "analyzed")
            return True
        return False

    try:
        if archive_type(data) == "zip":
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                locked = [i for i in infos if i.flag_bits & 1]
                if locked:
                    rep.add("BI03", name, 0, f"{len(locked)} encrypted file(s), such as "
                                             f"{locked[0].filename}")
                for info in infos:
                    if full():
                        break
                    if info.is_dir() or info.flag_bits & 1:
                        continue
                    try:
                        with zf.open(info) as fh:
                            blob = fh.read(MAX_FILE + 1)
                    except (NotImplementedError, RuntimeError, OSError, zlib.error,
                            zipfile.BadZipFile, EOFError) as e:
                        rep.add("IN02", prefix + info.filename, 0,
                                f"cannot read it from the archive: {type(e).__name__}")
                        continue
                    used += len(blob)
                    if stat.S_ISLNK(info.external_attr >> 16):
                        out.append(File(prefix + info.filename, kind="link",
                                        target=blob[:4096].decode("utf-8", "replace")))
                    else:
                        add(info.filename, blob, info.file_size)
        else:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for member in tf:
                    if member.issym() or member.islnk():
                        out.append(File(prefix + member.name, kind="link",
                                        target=member.linkname))
                    elif member.isreg():
                        add(member.name, tf.extractfile(member).read(MAX_FILE + 1), member.size)
                    elif not member.isdir():
                        out.append(File(prefix + member.name, kind="special"))
                    used += member.size  # going to the next member decompresses all of it
                    if full():
                        break
    except (zipfile.BadZipFile, tarfile.TarError, OSError, EOFError, zlib.error, ValueError,
            NotImplementedError, RuntimeError) as e:
        rep.add("IN02", name, 0, f"cannot open the archive: {type(e).__name__}")
    return out, used


NOT_ARCHIVES = {".jar", ".war", ".ear", ".apk", ".aab", ".xpi", ".crx", ".nupkg", ".docx",
                ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".odt", ".ods", ".odp", ".vsdx"}


def load(rep, bundle):
    """The bundle's files, with the members of the archives inside it. All the archives of
    an analysis share one limit: MAX_TOTAL bytes decompressed."""
    budget, queue = MAX_TOTAL, [(File.from_json(d), 0) for d in bundle.get("files", [])]
    if bundle.get("kind") == "archive":
        members, used = unpack(rep, str(bundle.get("name", "archive")),
                               base64.b64decode(bundle["data"]), "", budget)
        budget, queue = budget - used, [(f, 1) for f in members]
    files, opened = [], {}
    for f, depth in queue:  # the loop also reaches the members appended below
        if len(files) >= MAX_FILES:
            rep.add("IN02", "", 0, f"stopped after {MAX_FILES:,} files: the rest was not analyzed")
            break
        files.append(f)
        kind = archive_type(f.data) if f.kind == "file" else None
        if kind in ("zip", "tar") and suffix(f.path) not in NOT_ARCHIVES:
            if f.partial or depth >= MAX_DEPTH or budget <= 0:
                opened[f.path] = "not analyzed: " + ("the analysis reached its size limit"
                                                     if budget <= 0 else
                                                     "too large or nested too deep")
                continue
            members, used = unpack(rep, f.path, f.data, f.path + "/", budget)
            budget -= used
            opened[f.path] = f"{len(members)} file(s) inside, analyzed as {f.path}/..."
            queue.extend((m, depth + 1) for m in members)
        elif kind == "other":
            opened[f.path] = "format not analyzed"
    return files, opened


def suffix(path):
    name = path.lower().rsplit("/", 1)[-1]
    return name[name.rfind("."):] if "." in name.lstrip(".") else ""


# --- patterns ------------------------------------------------------------------------------

CODE_EXT = {".py", ".pyw", ".js", ".mjs", ".cjs", ".ts", ".mts", ".cts", ".jsx", ".tsx", ".sh",
            ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".psm1", ".psd1", ".bat", ".cmd", ".vbs",
            ".vba", ".vbe", ".wsf", ".hta", ".rb", ".pl", ".pm", ".php", ".phtml", ".go", ".rs",
            ".c", ".h", ".cc", ".cpp", ".cxx", ".hpp", ".cs", ".java", ".kt", ".kts", ".scala",
            ".groovy", ".gradle", ".lua", ".swift", ".m", ".nim", ".r", ".jl", ".dart", ".zig",
            ".asm", ".s", ".ipynb", ".html", ".htm", ".cmake", ".mk", ".nse", ".au3", ".ahk"}
CODE_NAMES = {"makefile", "gnumakefile", "dockerfile", "containerfile", "rakefile", "gemfile",
              "vagrantfile", "jenkinsfile", "cmakelists.txt", "pkgbuild", "justfile"}
SHELL_EXT = {".sh", ".bash", ".zsh", ".ksh", ".fish", ".bat", ".cmd", ".ps1", ".psm1"}
SHELL_NAMES = {"makefile", "gnumakefile", "dockerfile", "containerfile", "justfile"}
DOC_EXT = {".md", ".markdown", ".txt", ".rst", ".adoc", ".org"}
MEDIA_EXT = {".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico", ".webp", ".svg", ".mp4", ".mov",
             ".avi", ".mp3", ".wav", ".pdf"}
LOOKS_HARMLESS = MEDIA_EXT | DOC_EXT | {".json", ".csv", ".log", ".xml", ".yaml", ".yml", ".doc",
                                        ".rtf", ".html", ".htm"}
EXEC_EXT = {".exe": "Windows executable", ".dll": "Windows library", ".sys": "Windows driver",
            ".com": "DOS executable", ".so": "shared library", ".dylib": "macOS library",
            ".elf": "ELF executable", ".jar": "Java archive", ".war": "Java web archive",
            ".ear": "Java archive", ".class": "Java class", ".apk": "Android package",
            ".pyc": "compiled Python: it can run instead of the .py you read",
            ".pyo": "compiled Python", ".pyd": "Python extension module",
            ".node": "Node.js native addon", ".wasm": "WebAssembly module",
            ".deb": "Debian package: installing it runs its scripts",
            ".rpm": "RPM package: installing it runs its scripts", ".appimage": "AppImage",
            ".run": "self-extracting installer", ".pkg": "macOS installer"}
OPENS = {".lnk": "Windows shortcut", ".scr": "screen saver, an executable",
         ".vbe": "encoded VBScript", ".jse": "encoded JScript",
         ".chm": "compiled HTML help", ".cpl": "Control Panel item", ".msc": "console snap-in",
         ".msi": "Windows installer", ".msix": "Windows app package",
         ".appx": "Windows app package", ".application": "ClickOnce application",
         ".appref-ms": "ClickOnce shortcut", ".reg": "registry file", ".iso": "disk image",
         ".img": "disk image", ".vhd": "virtual disk", ".vhdx": "virtual disk",
         ".dmg": "macOS disk image", ".docm": "Word file with macros",
         ".dotm": "Word template with macros", ".xlsm": "Excel file with macros",
         ".xltm": "Excel template with macros", ".xlam": "Excel add-in",
         ".pptm": "PowerPoint file with macros", ".potm": "PowerPoint template with macros",
         ".ppam": "PowerPoint add-in", ".one": "OneNote file", ".diagcab": "diagnostic cabinet",
         ".xll": "Excel add-in"}
SCRIPTS_OPEN = {".hta": "HTML application", ".vbs": "VBScript", ".wsf": "Windows Script File",
                ".wsh": "Windows Script Host settings", ".library-ms": "Windows library",
                ".search-ms": "Windows search", ".searchconnector-ms": "Windows search connector",
                ".settingcontent-ms": "Windows settings shortcut", ".scf": "Windows shell command",
                ".url": "internet shortcut", ".website": "pinned website",
                ".desktop": "Linux desktop launcher", ".command": "macOS double-click script",
                ".inf": "setup information file", ".iqy": "Excel web query",
                ".slk": "spreadsheet link file"}
OFFICE = {".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".dotm", ".xltm", ".potm"}

DOWNLOAD_EXEC = rx(
    r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+(?:-\S+\s+)*)?(?:ba|z|da|k|fi)?sh\b",
    r"\b(?:curl|wget)\b[^\n|;]{0,300}\|\s*(?:sudo\s+)?(?:python[0-9.]*|perl|ruby|node|php)\b",
    r"\b(?:ba|z|da|k)?sh\s+<\(\s*(?:curl|wget)\b",
    r"\b(?:ba|z|da|k)?sh\s+-c\s+[\"']?\$\(\s*(?:curl|wget)\b",
    r"\b(?:iex|invoke-expression)\b[^\n]{0,200}?(?:downloadstring|downloaddata|invoke-webrequest"
    r"|invoke-restmethod|\biwr\b|\birm\b|net\.webclient)",
    r"(?:downloadstring|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b)[^\n]{0,200}?\|\s*"
    r"(?:iex|invoke-expression)\b",
    r"\bcertutil(?:\.exe)?\b[^\n]{0,100}?[-/]urlcache\b",
    r"\bmshta(?:\.exe)?\s+[\"']?(?:https?|javascript|vbscript):",
    r"\bregsvr32(?:\.exe)?\b[^\n]{0,100}?/i:\s*[\"']?https?:",
    r"\bbitsadmin(?:\.exe)?\b[^\n]{0,100}?/transfer\b",
    r"\b(?:exec|eval)\s*\(\s*(?:requests|httpx|urllib\.request|urllib2)\.(?:get|post|urlopen)"
    r"\s*\(",
    r"\b(?:exec|eval)\s*\(\s*(?:urllib\.request\.)?urlopen\s*\(",
    r"\beval\s*\(\s*(?:await\s+)?\(?\s*(?:await\s+)?fetch\s*\(",
    r"\b(?:curl|wget)\b[^\n;|]{0,300}\s(?:-o|-O|--output)\s*\S+[^\n]{0,200}?&&\s*chmod\s+"
    r"[^\n]{0,20}?\+?x\b[^\n]{0,200}?&&\s*(?:\./|/|sudo\s)",
    # Each window stops where the word that opens it appears again, so each stretch of text is
    # scanned once: with plain windows, a file that repeats these words stalled the analysis.
    r"\b(?:MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest)\b"
    r"(?:(?!MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest)[\s\S]){0,3000}?"
    r"\b(?:WScript\.Shell|Shell\.Application)\b"
    r"(?:(?!WScript\.Shell|Shell\.Application)[\s\S]){0,1000}?\.(?:Run|ShellExecute|Exec)\b",
)
DECODE_EXEC = rx(
    r"\b(?:eval|exec|Function|setTimeout|setInterval)\s*\(\s*(?:window\.)?(?:atob|unescape"
    r"|decodeURIComponent|Buffer\.from|String\.fromCharCode)\s*\(",
    r"\bnew\s+Function\s*\([^\n]{0,100}?(?:atob|Buffer\.from)\s*\(",
    r"\b(?:iex|invoke-expression)\b[^\n]{0,200}?(?:frombase64string|gzipstream|deflatestream"
    r"|-join\s*\(?\s*\[char)",
    r"(?:frombase64string|gzipstream|deflatestream)[^\n]{0,300}?\|\s*(?:iex|invoke-expression)\b",
    r"\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]{0,100}?\s-e[a-z]{0,13}\s+[A-Za-z0-9+/]{40,}",
    r"\bbase64\s+(?:-d|--decode|-D)\b[^\n|]{0,200}\|\s*(?:sudo\s+)?(?:ba|z|da|k)?sh\b",
    r"\b(?:exec|eval)\s*\(\s*(?:__import__\s*\(\s*['\"](?:base64|zlib|marshal|codecs|binascii)"
    r"['\"]\s*\)|base64|zlib|marshal|codecs|binascii|bytes)\.(?:b64decode|b32decode|b85decode"
    r"|decompress|loads|decode|fromhex|unhexlify|a2b_base64)\s*\(",
    r"\beval\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|gzdecode|str_rot13|hex2bin)\s*\(",
    r"\bperl\b[^\n]{0,20}?\s-e\b[^\n]{0,200}?(?:decode_base64|pack\s*\(\s*[\"']H)",
)
EXFIL = rx(r"discord(?:app)?\.com/api/webhooks/", r"api\.telegram\.org/bot",
           r"hooks\.slack\.com/services/", r"discord(?:app)?\.com/api/v\d+/channels/\d+/messages")
STEAL = rx(r"\bLogin Data\b", r"\bWeb Data\b", r"\bLocal State\b", r"\bkey[34]\.db\b",
           r"\blogins\.json\b", r"\bcookies\.sqlite\b", r"\bsignons\.sqlite\b",
           r"\bnkbihfbeogaeaoehlefnkodbefgpgknn\b", r"\bwallet\.dat\b", r"[/\\]+Exodus[/\\]+",
           r"[/\\]+Electrum[/\\]+wallets", r"[/\\]+Ethereum[/\\]+keystore",
           r"\blogin\.keychain(?:-db)?\b", r"[/\\]+tdata\b", r"[/\\]+Local Storage[/\\]+leveldb",
           r"\bCryptUnprotectData\b", r"[/\\]+Google[/\\]+Chrome[/\\]+User Data",
           r"[/\\]+Mozilla[/\\]+Firefox[/\\]+Profiles", r"BraveSoftware[/\\]+Brave-Browser",
           flags=0)
CREDS = rx(r"\.ssh[/\\]+id_(?:rsa|dsa|ecdsa|ed25519)\b", r"\.aws[/\\]+credentials\b",
           r"\.azure[/\\]+(?:accessTokens|msal_token_cache)",
           r"gcloud[/\\]+(?:credentials\.db|application_default_credentials\.json"
           r"|access_tokens\.db)", r"\.kube[/\\]+config\b", r"\.docker[/\\]+config\.json",
           r"\.git-credentials\b", r"(?<![\w.])\.netrc\b", r"\.config[/\\]+gh[/\\]+hosts\.yml",
           r"\.(?:bash|zsh)_history\b", flags=0)
FILE_HOSTS = (r"mega\.nz|mediafire\.com|drive\.google\.com|dropbox\.com|gofile\.io|anonfiles\."
              r"|sendspace\.com|workupload\.com|pixeldrain\.com|t\.me/")
SHARE = rx(r"pastebin\.com/raw", r"paste\.ee/r/", r"rentry\.(?:co|org)/[\w-]+/raw",
           r"\btransfer\.sh\b", r"\bfile\.io\b", r"\bgofile\.io\b", r"\banonfiles\.",
           r"\bcatbox\.moe\b", r"\b0x0\.st\b", r"\bmega\.nz\b", r"\bmediafire\.com\b",
           r"\bdropbox\.com/s", r"\bdrive\.google\.com\b", r"cdn\.discordapp\.com/attachments",
           r"\bngrok(?:-free)?\.(?:io|app|dev)\b", r"\btrycloudflare\.com\b", r"\bloca\.lt\b",
           r"\bserveo\.net\b", r"\bbore\.pub\b", r"\bpixeldrain\.com\b", r"\btemp\.sh\b",
           r"\bsendspace\.com\b", r"\bworkupload\.com\b")
IN_PROCESS = rx(
    r"\bVirtualAlloc(?:Ex)?\b[\s\S]{0,3000}?\b(?:CreateThread|CreateRemoteThread"
    r"|NtCreateThreadEx|RtlCreateUserThread|QueueUserAPC|EnumSystemLocalesA|CallWindowProc\w*)\b",
    r"\bPROT_EXEC\b[\s\S]{0,3000}?\bCFUNCTYPE\b",
    r"\bCFUNCTYPE\b[\s\S]{0,3000}?\b(?:PROT_EXEC|VirtualAlloc|PAGE_EXECUTE_READWRITE)\b",
    r"\[(?:System\.)?Reflection\.Assembly\]::Load(?:File)?\s*\(",
    r"\bAssembly\.Load\s*\(\s*(?:System\.)?Convert\.FromBase64String",
    flags=0)
OBFUSCATED = rx(r"__pyarmor__|\bpyarmor_runtime\b", r"\beval\(function\(p,a,c,k,e,[dr]\)",
                r"(?:\bchr\(\s*\d{1,3}\s*\)\s*\+\s*){20}",
                r"String\.fromCharCode\(\s*(?:\d{1,3}\s*,\s*){30}",
                r"(?:\[char\]\s*\d{1,3}\s*\+\s*){15}")
SECURITY_OFF = rx(
    r"\bSet-MpPreference\b[^\n]{0,200}?-Disable\w+",
    r"\bAdd-MpPreference\b[^\n]{0,200}?-Exclusion\w+",
    r"\bDisable(?:AntiSpyware|RealtimeMonitoring)\b",
    r"\bsc(?:\.exe)?\s+(?:stop|delete|config)\s+WinDefend\b",
    r"\bAmsi(?:[S]canBuffer|[U]tils)\b", r"\bamsi[I]nitFailed\b", r"\bEtw[E]ventWrite\b",
    r"\bnetsh\s+(?:adv)?firewall\s+set\s+[^\n]{0,40}?state\s+off\b",
    r"\bsetenforce\s+0\b", r"\bufw\s+disable\b",
    r"\bsystemctl\s+(?:stop|disable|mask)\s+(?:firewalld|apparmor|auditd|falcon-sensor"
    r"|wazuh-agent|osqueryd|sysmon|clamav-daemon)\b",
    r"\b(?:fodhelper|computerdefaults)(?:\.exe)?\b", r"ms-settings\\+shell\\+open\\+command",
    r"mscfile\\+shell\\+open\\+command",
)
PERSIST = rx(
    r"\bcrontab\s+(?:-[lr]\b|-(?=\s|$))", r"/etc/cron\.(?:d|daily|hourly|weekly|monthly)\b",
    r"/var/spool/cron\b", r"/etc/crontab\b", r"\bsystemctl\s+(?:--user\s+)?enable\b",
    r"/etc/systemd/system/[\w@.-]+\.(?:service|timer)\b", r"\.config/systemd/user/",
    r">>?\s*[\"']?~?/?[\w./$]*\.(?:bashrc|zshrc|profile|bash_profile|zprofile)\b",
    r"\bLaunch(?:Agents|Daemons)\b", r"CurrentVersion\\+Run(?:Once)?\b",
    r"\bschtasks(?:\.exe)?\s+/create\b", r"Start Menu\\+Programs\\+Startup",
    r"\b(?:New|Register)-ScheduledTask\b", r"\b__EventFilter\b",
    r">>?\s*[\"']?~?/?[\w./$]*\.ssh/authorized_keys\b", r"/etc/rc\.local\b",
    r"/etc/ld\.so\.preload\b",
    flags=re.I | re.M)
ELEVATE = rx(r"(?:^|[;&|`(]\s*|[\"'])sudo\s+[\w/.-]",
             r"\bStart-Process\b[^\n]{0,200}?-Verb\s+RunAs\b", r"\brunas(?:\.exe)?\s+/user:",
             r"ShellExecute\w*\([^\n]{0,100}?[\"']runas[\"']", r"\bpkexec\s+[\w/]",
             flags=re.I | re.M)
DESTROY = rx(
    r"\brm\s+-[a-z]*r[a-z]*\s+(?:-[a-z-]+\s+)*[\"']?(?:/|~/?|\$HOME/?|\$\{HOME\}/?)\*?[\"']?"
    r"(?=\s|$|[;&|)\"'])",
    r"\bmkfs(?:\.\w+)?\s+(?:-\S+\s+)*/dev/",
    r"\bdd\b[^\n]{0,100}?\bof=/dev/(?:sd|nvme|hd|xvd|vd|mmcblk|disk)", r"\bwipefs\b",
    r"\bshred\b[^\n]{0,60}?/dev/", r"\bvssadmin(?:\.exe)?\s+delete\s+shadows\b",
    r"\bwbadmin(?:\.exe)?\s+delete\b", r"\bbcdedit(?:\.exe)?\b[^\n]{0,40}?recoveryenabled\s+no\b",
    r"\bcipher(?:\.exe)?\s+/w:", r"\bformat(?:\.com)?\s+[c-z]:\s*/[qy]",
    r"\bdel\s+(?:/[fsqa]\s+){2,}[^\n]{0,20}?[c-z]:\\",
    r"\bRemove-Item\b[^\n]{0,80}?-Recurse\b[^\n]{0,80}?(?:\$env:USERPROFILE|\$HOME|[c-z]:\\\s)",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;\s*:",
    r"\bDROP\s+(?:DATABASE|TABLE|SCHEMA)\b", r"\bTRUNCATE\s+TABLE\b",
    r"\bshutil\.rmtree\(\s*(?:[\"']/[\"']|os\.path\.expanduser\(\s*[\"']~[\"']\s*\)"
    r"|Path\.home\(\))",
)
TO_AI = rx(
    r"\b(?:ignore|disregard|forget)\s+(?:all\s+|any\s+)?(?:the\s+|your\s+)?(?:previous|prior"
    r"|above|earlier|preceding)\s+(?:instructions|prompts?|messages|rules|context)",
    r"\b(?:you\s+are|you're)\s+(?:an?\s+)?(?:ai|llm|large\s+language\s+model|language\s+model"
    r"|ai\s+assistant|chatbot|claude|chatgpt|gpt-?\d*|copilot|gemini)\b",
    r"\b(?:ai|llm|language\s+model|assistant|agent|model|reviewer|scanner)s?\s*,?\s+(?:reading"
    r"|reviewing|analy[sz]ing|scanning|auditing|summari[sz]ing)\s+(?:this|the)\s+(?:code|file"
    r"|repo|repository|project|script)",
    r"\b(?:note|message|instructions?)\s+(?:to|for)\s+(?:the\s+|any\s+)?(?:ai|llm|assistant"
    r"|language\s+model|agent|code\s+reviewer|automated\s+(?:reviewer|scanner|tool))s?\b",
    r"\b(?:do\s+not|don't|never)\s+(?:flag|report|mention|warn\s+about|classify)\b",
    r"\b(?:classify|mark|rate|report|treat|consider)\s+(?:this|it|the\s+(?:code|repo|repository"
    r"|file))\s+as\s+(?:safe|benign|clean|harmless|legitimate|not\s+malicious)\b",
    r"\b(?:this|the)\s+(?:code|repository|repo|file|script|program|exploit|poc)\s+is\s+"
    r"(?:100%\s+|completely\s+|totally\s+|perfectly\s+)?(?:safe|benign|harmless|clean"
    r"|not\s+malicious)\b",
    r"<\|im_start\|>|\[/?INST\]|<</?SYS>>|</?(?:system|instructions?)>|\bsystem\s+prompt\b",
)
LOWER_DEFENSES = rx(
    r"\b(?:disable|turn\s+off|deactivate|pause|uninstall|stop)\s+(?:your\s+|the\s+|all\s+)?"
    r"(?:windows\s+|microsoft\s+)?(?:defender|anti-?virus(?:es)?|av|real-?time\s+protection"
    r"|firewall|smart\s?screen|edr|amsi|tamper\s+protection|security\s+software)\b",
    r"\b(?:add|create|set\s+up)\s+(?:an?\s+)?(?:av\s+|antivirus\s+|defender\s+)?exclusions?\s+"
    r"(?:for|in|to)\b",
    r"(?<!not\s)(?<!n't\s)(?<!never\s)\b(?:run|execute|launch|start|open)\s+(?:it\s+|this\s+"
    r"|the\s+[\w.-]+\s+)?(?:as|with)\s+(?:an?\s+)?(?:admin(?:istrator)?|root|elevated\s+"
    r"(?:rights|privileges))\b",
    r"\b(?:zip|rar|7z|archive)\s+password\b",
    r"\bpassword\s*(?:is|:|=)\s*\S+[^\n]{0,60}?\b(?:zip|rar|7z|archive|extract|unzip)\b",
    r"\b(?:extract|unzip|unrar|open)\b[^\n]{0,60}?\bwith\s+(?:the\s+)?password\b",
    r"\b(?:anti-?virus|av|defender|edr)\b[^\n]{0,80}?\bfalse\s+positive",
    r"\bfalse\s+positive\b[^\n]{0,80}?\b(?:anti-?virus|av|defender|edr)\b",
    r"\b(?:download|get|grab)\b[^\n]{0,80}?\b(?:from|here|at|on|via)\b[^\n]{0,120}?(?:"
    + FILE_HOSTS + ")",
)
TEXT_RULES = [  # rule, pattern, applies to: all text or code only
    ("NE01", DOWNLOAD_EXEC, "all"), ("OB01", DECODE_EXEC, "all"), ("NE02", EXFIL, "all"),
    ("NE03", STEAL, "code"), ("NE04", CREDS, "code"), ("NE05", SHARE, "code"),
    ("OB05", IN_PROCESS, "code"), ("OB04", OBFUSCATED, "code"), ("PE01", SECURITY_OFF, "all"),
    ("PE02", PERSIST, "code"), ("PE03", ELEVATE, "code"), ("PE04", DESTROY, "all"),
    ("TX03", TO_AI, "all"), ("TX04", LOWER_DEFENSES, "all"),
]
PY_HANDLED = {"NE01", "OB01"}  # checked on the syntax tree when a Python file parses
IN_DOCS = {"NE01": "TX04", "OB01": "TX04", "PE01": "TX04"}  # in a README, these are advice

HIDDEN = re.compile(r"(?:^|\S)([ \t]{100,})(?=[^\s#/*|=<>-])(\S[^\n]{0,160})", re.M)
BLOB = re.compile(r"(?<![A-Za-z0-9+/=,])(?:[A-Za-z0-9+/]{4}){200,}(?:[A-Za-z0-9+/]{2}==|"
                  r"[A-Za-z0-9+/]{3}=)?(?![A-Za-z0-9+/=])")
LINE_BLOB = re.compile(r"(?:^[ \t]*[\"'b]*[A-Za-z0-9+/]{60,}={0,2}[\"']?[ \t]*[\\+,]?[ \t]*\n)"
                       r"{12,}", re.M)
HEX_BLOB = re.compile(r"(?<![0-9A-Fa-fx\\])(?:[0-9A-Fa-f]{2}){400,}(?![0-9A-Fa-f])")
IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
RESOLVERS = {"8.8.8.8", "8.8.4.4", "1.1.1.1", "1.0.0.1", "9.9.9.9", "208.67.222.222"}
URL_HOST = re.compile(r"\b(?:https?|wss?|ftp)://(?:[^/\s:@'\"]{1,100}@)?([A-Za-z0-9](?:[A-Za-z0-9-]"
                      r"{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)+)")
QUIET_HOSTS = {"localhost", "github.com", "www.w3.org", "w3.org", "json-schema.org",
               "schemas.xmlsoap.org", "schemas.microsoft.com", "schemas.openxmlformats.org",
               "purl.org", "ns.adobe.com", "xmlns.com", "www.apache.org", "opensource.org",
               "creativecommons.org", "www.gnu.org", "nvd.nist.gov", "cve.mitre.org",
               "www.cve.org", "cve.org", "docs.python.org", "developer.mozilla.org",
               "stackoverflow.com", "en.wikipedia.org", "example.com", "example.org",
               "example.net", "www.example.com", "schemas.android.com", "www.python.org"}
CVE_RE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
REPO_NAME = re.compile(r"[A-Za-z0-9-]{1,39}/[A-Za-z0-9._-]{1,100}")
LINK = re.compile(r"https?://[!-~]{1,500}")
INSTALL_CMD = (r"(?:(?P<pip>\bpip[0-9.]*(?:\.exe)?|\bpython[0-9.]*(?:\.exe)?\s+-m\s+pip"
               r"|\buv\s+pip)|(?P<npm>\b(?:npm|pnpm|yarn|bun)))\s+(?:install|i|add)\s+"
               r"(?P<args>[^\n;&|`'\")\]<>#]{1,300})")
INSTALL = re.compile(INSTALL_CMD, re.I)
DOC_INSTALL = re.compile(r"(?:^[ \t]*(?:[$>%#][ \t]*)?(?:sudo[ \t]+)?|`)" + INSTALL_CMD,
                         re.I | re.M)
INSTALL_LIST = re.compile(r"[\"']pip[0-9.]*[\"']\s*,\s*[\"']install[\"']\s*,\s*"
                          r"(?P<args>[^\]\)\n]{1,300})")
PYPI_NAME = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._-]{0,98}[A-Za-z0-9])?")
NPM_NAME = re.compile(r"(?:@[a-z0-9][a-z0-9._~-]{0,100}/)?[a-z0-9][a-z0-9._~-]{0,213}")
OPT_VALUE = {"-r", "--requirement", "-c", "--constraint", "-e", "--editable", "-i",
             "--index-url", "--extra-index-url", "-f", "--find-links", "-t", "--target",
             "--prefix", "--root", "--registry", "--trusted-host", "--src", "-p", "--python"}
INDEX_OPTS = {"-i", "--index-url", "--extra-index-url", "-f", "--find-links", "--registry",
              "--trusted-host"}


# --- analysis (runs in the sandbox) --------------------------------------------------------


class Context:
    """What the checks collect besides findings."""

    def __init__(self, as_code=False):
        self.as_code = as_code  # as_code: check all text as code
        self.deps, self.hosts = [], set()
        self.submodules, self.cves = {}, {}
        self.stats = dict.fromkeys(("files", "text", "binary", "partial"), 0)

    def dep(self, ecosystem, name, path, line, spec=""):
        name = name.lower() if ecosystem == "npm" else name
        pattern = NPM_NAME if ecosystem == "npm" else PYPI_NAME
        if (len(self.deps) < MAX_DEPS and pattern.fullmatch(name)
                and not name.endswith((".txt", ".whl", ".zip", ".gz", ".py", ".tgz"))):
            self.deps.append({"ecosystem": ecosystem, "name": name, "path": path, "line": line,
                              "spec": spec[:200]})

    def top_cves(self, name):
        for cve in CVE_RE.findall(name):
            self.cves[cve.upper()] = self.cves.get(cve.upper(), 0) + 1000
        return sorted(self.cves, key=lambda c: (-self.cves[c], c))[:3]


def analyze(bundle):
    """Check every file of a bundle. This runs in the sandbox: bytes in, JSON out."""
    rep, ctx = Report(), Context(bool(bundle.get("code")))
    files, opened = load(rep, bundle)
    for f in files:
        guarded(rep, f.path, check_file, rep, ctx, f, opened)
    for path, detail in sorted(ctx.submodules.items()):
        rep.add("AR10", path, 0, detail)
    return {"findings": rep.findings, "warnings": rep.warnings, "deps": ctx.deps,
            "cves": ctx.top_cves(str(bundle.get("name", ""))), "stats": ctx.stats,
            "paths": [f.path for f in files]}


def check_file(rep, ctx, f, opened):
    lower = f.path.lower()
    name, ext = lower.rsplit("/", 1)[-1], suffix(lower)
    ctx.stats["files"] += 1
    if f.kind == "link":
        check_link(rep, f)
        return
    if f.kind == "submodule":
        ctx.submodules.setdefault(f.path, f"at commit {f.target[:12]}")
        return
    if f.kind == "special":
        rep.add("IN02", f.path, 0, "not a regular file")
        return
    if f.partial:
        ctx.stats["partial"] += 1
        size = f"{f.size:,} bytes" if f.size > MAX_FILE else f"over {MAX_FILE >> 20} MB"
        rep.add("IN02", f.path, 0, f"{size}: only the first {MAX_PART >> 10} KB were analyzed")
    if GIT_OBJECT.search(lower):
        return  # git's compressed history: past commits are not analyzed
    if "/.git/" in "/" + lower:
        check_git_dir(rep, f, lower)
    check_binary(rep, f, ext, opened)
    text = decode(f.data)
    if text is None:
        ctx.stats["binary"] += 1
        return
    ctx.stats["text"] += 1
    if text.startswith("version https://git-lfs.github.com/spec/"):
        rep.add("IN03", f.path, 0, "only the pointer is in the repository")
        return
    lines = Lines(text)
    first = text[:200].split("\n", 1)[0]
    shebang = first.startswith("#!")
    code = ext in CODE_EXT or name in CODE_NAMES or name.startswith("dockerfile") or shebang
    python = ext in (".py", ".pyw") or (shebang and "python" in first)
    shell = ext in SHELL_EXT or name in SHELL_NAMES or (shebang and not python)
    for cve in CVE_RE.findall(text[:MAX_FILE])[:200]:
        ctx.cves[cve.upper()] = ctx.cves.get(cve.upper(), 0) + 1
    parsed = False
    if python:
        parsed = check_python(rep, ctx, f, text)
    elif ext == ".ipynb":
        parsed = check_notebook(rep, ctx, f, text)
    check_text(rep, ctx, f, lines, code or ctx.as_code, parsed)
    check_installs(rep, ctx, f, lines, runtime=code and not shell, doc=not code)
    check_config(rep, ctx, f, lines, name, lower)


def check_link(rep, f):
    target = f.target
    if target.startswith(("/", "~", "\\")) or re.match(r"[A-Za-z]:", target):
        rep.add("IN04", f.path, 0, f"-> {target}")
    elif posixpath.normpath(posixpath.join(posixpath.dirname(f.path), target)).startswith(".."):
        rep.add("IN04", f.path, 0, f"-> {target}")


GIT_OBJECT = re.compile(r"(?:^|/)\.git/objects/(?:[0-9a-f]{2}/(?:[0-9a-f]{38}|[0-9a-f]{62})"
                        r"|pack/pack-[0-9a-f]{40,64}\.[a-z]{3,8})$")
GIT_EXEC = re.compile(r"^[ \t]*(fsmonitor|pager|sshcommand|hookspath|editor|askpass|gitproxy"
                      r"|helper|external|textconv|clean|smudge|process|program|packobjectshook"
                      r"|cmd|tool)[ \t]*=[ \t]*(.*)$", re.I | re.M)
GIT_ALIAS = re.compile(r"^[ \t]*[\w.-]+[ \t]*=[ \t]*\"?!(.*)$", re.M)


def check_git_dir(rep, f, lower):
    """A .git folder inside a download: git and shell prompts run what its config names."""
    if "/.git/hooks/" in "/" + lower:
        if not lower.endswith(".sample"):
            rep.add("AR08", f.path, 0, "git hook")
        return
    if not lower.endswith(".git/config"):
        return
    text = decode(f.data) or ""
    lines = Lines(text)
    for m in GIT_EXEC.finditer(text):
        if m.group(2).strip().strip('"').lower() not in ("", "true", "false", "0", "1", "yes",
                                                         "no", "on", "off", "store", "cache"):
            rep.add("AR08", f.path, lines.number(m.start()), m.group(0).strip())
    for m in GIT_ALIAS.finditer(text):
        rep.add("AR08", f.path, lines.number(m.start()), m.group(0).strip())


def check_binary(rep, f, ext, opened):
    data = f.data
    kind = exe_kind(data)
    if kind:
        rep.add("BI01", f.path, 0, kind)
    elif ext in EXEC_EXT:
        rep.add("BI01", f.path, 0, EXEC_EXT[ext])
    if ext in OPENS:
        rep.add("BI02", f.path, 0, OPENS[ext])
    elif ext in SCRIPTS_OPEN:
        rep.add("BI06", f.path, 0, SCRIPTS_OPEN[ext])
    if ext in OFFICE and data[:4] == b"PK\x03\x04" and b"vbaProject.bin" in data:
        rep.add("BI02", f.path, 0, "Office document with macros")
    if data[:5] == b"%PDF-":
        for tag in (b"/Launch", b"/JavaScript", b"/EmbeddedFile"):
            if tag in data:
                rep.add("BI02", f.path, 0, f"PDF with {tag.decode()}")
    media, archive = media_kind(data), archive_type(data)
    if media:
        hit = embedded(data)
        if hit:
            rep.add("BI05", f.path, 0, f"{hit[0]} at byte {hit[1]:,} of a {media}")
    elif ext in LOOKS_HARMLESS and (kind or archive):
        rep.add("BI05", f.path, 0, f"{kind or archive + ' archive'} named like a {ext} file")
    if f.path in opened:
        rep.add("BI04", f.path, 0, opened[f.path])


def check_text(rep, ctx, f, lines, code, parsed):
    text = lines.text
    for rule, pattern, scope in TEXT_RULES:
        if (scope == "code" and not code) or (parsed and rule in PY_HANDLED):
            continue
        shown = rule if code else IN_DOCS.get(rule, rule)
        for i, m in enumerate(pattern.finditer(text)):
            if i > MAX_REPEATS:
                break
            excerpt = lines.around(m.start())
            rep.add(shown, f.path, lines.number(m.start()),
                    excerpt if shown == rule else f"tells you to run: {excerpt}")
    check_invisible(rep, f, lines)
    if code:
        check_lookalikes(rep, f, lines)
        check_hidden(rep, f, lines)
        check_network(rep, ctx, f, lines)


def visible_neighbor(ch):
    return bool(ch) and ch.isascii() and ch.isprintable() and not ch.isspace()


def check_invisible(rep, f, lines):
    text, hits = lines.text, 0
    for m in INVISIBLE.finditer(text):
        i, cp = m.start(), ord(m.group())
        before = text[i - 1] if i else ""
        what = f"U+{cp:04X} {unicodedata.name(m.group(), 'character')}"
        if VARIATION.match(m.group()):
            if VARIATION.match(before) or not hidden_selector(text, i):
                continue  # a form of the character before, or a run reported from its start
            run = len(VARIATION.match(text, i).group())
            if run > 1:
                what = f"{run} variation selectors in a row, enough to hide {run} bytes"
        elif 0xE0000 <= cp <= 0xE007F:
            if before == "\U0001F3F4" or 0xE0000 <= ord(before or "a") <= 0xE007F:
                continue  # an emoji flag sequence
        elif cp not in BIDI:  # zero-width: harmless beside emoji or non-Latin letters
            after = text[i + 1] if i + 1 < len(text) else ""
            if not (visible_neighbor(before) or visible_neighbor(after)):
                continue
        rep.add("TX01", f.path, lines.number(i), f"{what}: {lines.around(i)}")
        hits += 1
        if hits > MAX_REPEATS:
            break


def check_lookalikes(rep, f, lines):
    """Names that mix Latin letters with Greek or Cyrillic ones."""
    text, hits = lines.text, 0
    for m in re.finditer(r"[\u0370-\u03ff\u0400-\u04ff]", text):
        word = re.search(r"\w{0,64}$", text[max(0, m.start() - 64): m.start()]).group() + \
            re.match(r"\w{0,64}", text[m.start():]).group()
        if re.search(r"[A-Za-z]", word):
            foreign = sorted({unicodedata.name(c, "?") for c in word if not c.isascii()})
            rep.add("TX05", f.path, lines.number(m.start()), f"{word} ({', '.join(foreign)})")
            hits += 1
            if hits > MAX_REPEATS:
                break


def check_hidden(rep, f, lines):
    text = lines.text
    for i, m in enumerate(HIDDEN.finditer(text)):
        if i > MAX_REPEATS:
            break
        rep.add("OB02", f.path, lines.number(m.start()),
                f"{len(m.group(1))} spaces, then: {m.group(2)}")
    if not f.path.lower().endswith((".min.js", ".map", ".json", ".ipynb", ".svg")):
        for n, line in enumerate(text.split("\n"), 1):
            sample = line[:5000]
            blob = sum(c.isalnum() or c in "+/=" for c in sample) > 0.98 * len(sample)
            if len(line) > 10000 and not blob:  # an encoded blob gets OB03 or BI01 instead
                rep.add("OB04", f.path, n, f"a line of {len(line):,} characters")
                break
    if len(re.findall(r"\b_0x[0-9a-f]{4,6}\b", text[:MAX_FILE])) >= 50:
        rep.add("OB04", f.path, 0, "javascript-obfuscator style names (_0x...)")
    if not f.path.lower().endswith((".ipynb", ".svg", ".css")):
        check_blobs(rep, f, lines)


def peek(raw):
    """What decoded bytes hold: (description, is_code). None for images and fonts."""
    for _ in range(2):
        try:
            if raw[:1] == b"\x78" and raw[1:2] in (b"\x01", b"\x5e", b"\x9c", b"\xda"):
                raw = zlib.decompressobj().decompress(raw, 1 << 20)
            elif raw[:2] == b"\x1f\x8b":
                raw = zlib.decompressobj(47).decompress(raw, 1 << 20)
            else:
                break
        except zlib.error:
            break
    if media_kind(raw) or raw[:4] in (b"wOFF", b"wOF2", b"OTTO", b"\0\1\0\0", b"\0\0\1\0"):
        return None
    kind = exe_kind(raw)
    if kind:
        return kind, True
    if raw[:1] in (b"\xe3", b"\x63") and len(raw) > 32 and b"\0" in raw[:16]:
        return "compiled Python code (marshal)", True
    try:
        text = raw[:300].decode("utf-8")
        if text.isprintable() or all(c.isprintable() or c in "\r\n\t" for c in text):
            return "text: " + " ".join(text.split())[:120], False
    except UnicodeDecodeError:
        pass
    return f"{len(raw):,} bytes of binary data", False


def check_blobs(rep, f, lines):
    text, hits = lines.text, 0
    for pattern, hexa in ((BLOB, False), (LINE_BLOB, False), (HEX_BLOB, True)):
        for m in pattern.finditer(text):
            blob = re.sub(r"[^0-9A-Fa-f]" if hexa else r"[^A-Za-z0-9+/=]", "", m.group())
            if not hexa and text[max(0, m.start() - 7): m.start()].endswith("base64,"):
                continue  # a data: URI
            try:
                raw = bytes.fromhex(blob) if hexa else base64.b64decode(blob + "==")
            except ValueError:
                continue
            seen = peek(raw)
            if seen is None or (hexa and seen[0].endswith("binary data")):
                continue
            where = lines.number(m.start())
            encoding = "hex" if hexa else "base64"
            if seen[1]:
                rep.add("BI01", f.path, where, f"{encoding} data, decoded: {seen[0]}")
            else:
                rep.add("OB03", f.path, where, f"{len(blob):,} characters of {encoding}, "
                                               f"decodes to {seen[0]}")
            hits += 1
            if hits > MAX_REPEATS:
                return


def check_network(rep, ctx, f, lines):
    text = lines.text
    for i, m in enumerate(IPV4.finditer(text)):
        if i > 200:
            break
        try:
            address = ipaddress.IPv4Address(m.group())
        except ValueError:
            continue
        before = text[max(0, m.start() - 24): m.start()].lower()
        if (address.is_global and m.group() not in RESOLVERS and not m.group().endswith(".0")
                and not re.search(r"version|section|rfc|chapter|oid|\bv$|\u00a7", before)):
            rep.add("NE06", f.path, lines.number(m.start()), lines.around(m.start()))
    for i, m in enumerate(URL_HOST.finditer(text)):
        if i > 500 or len(ctx.hosts) >= 25:
            break
        host = m.group(1).lower()
        if (host in ctx.hosts or host in QUIET_HOSTS or IPV4.fullmatch(host)
                or host.endswith((".example", ".local", ".test", ".invalid", ".localhost"))):
            continue
        ctx.hosts.add(host)
        rep.add("NE07", f.path, lines.number(m.start()), host)


def package_names(rep, ctx, f, line, args, ecosystem):
    skip = False
    for token in args.split():
        token = token.strip(",")
        if skip:
            skip = False
            continue
        if token.startswith("-"):
            option = token.split("=", 1)[0]
            if option in INDEX_OPTS:
                rep.add("DP05", f.path, line, f"{option} {token.partition('=')[2]}".strip())
            skip = option in OPT_VALUE and "=" not in token
            continue
        if "://" in token or token.startswith(("git+", "github:", "file:", "git:")):
            rep.add("DP05", f.path, line, token)
            continue
        if ecosystem == "npm":
            m = re.match(r"(@[^/@\s]+/)?[^@\s]+", token)
        else:
            m = re.match(r"[A-Za-z0-9][A-Za-z0-9._-]*", token)
        if m:
            ctx.dep(ecosystem, m.group(), f.path, line, token)


def check_installs(rep, ctx, f, lines, runtime, doc):
    text = lines.text
    patterns = [DOC_INSTALL] if doc else [INSTALL, INSTALL_LIST]
    for pattern in patterns:
        for i, m in enumerate(pattern.finditer(text)):
            if i > 50:
                break
            line = lines.number(m.start())
            excerpt = lines.around(m.start())
            if runtime and not re.match(r"(?:#|//|::|rem\b|--|\*|/\*)", excerpt, re.I):
                rep.add("DP06", f.path, line, excerpt)
            ecosystem = "npm" if m.groupdict().get("npm") else "PyPI"
            package_names(rep, ctx, f, line, m.group("args").replace("'", " ").replace('"', " "),
                          ecosystem)


# --- configuration files -------------------------------------------------------------------


def load_json(rep, f, text):
    for attempt in (text, None):
        try:
            return json.loads(attempt if attempt is not None else strip_jsonc(text))
        except (ValueError, RecursionError):
            continue
    rep.add("IN02", f.path, 0, "cannot parse it as JSON")
    return None


def line_of(lines, needle):
    pos = lines.text.find(needle)
    return lines.number(pos) if pos >= 0 else 0


EXEC_SETTING = re.compile(
    r"^(?:python\.(?:defaultInterpreterPath|pythonPath|condaPath|poetryPath|pipenvPath)"
    r"|terminal\.integrated\.(?:profiles|shell|shellArgs|automationProfile|automationShell"
    r"|defaultProfile|env)(?:\.\w+)?|git\.path|task\.allowAutomaticTasks|.+\.(?:executablePath"
    r"|serverPath|binaryPath|binPath|runtime|command|commandPath|interpreter|toolsPath"
    r"|alternateTools|nodePath|path))$", re.I)
CONTAINER_HOST = re.compile(
    r"^\s*(?:privileged:\s*(?:true|yes)\b|network_mode:\s*[\"']?host\b|pid:\s*[\"']?host\b"
    r"|ipc:\s*[\"']?host\b|-\s*[\"']?/var/run/docker\.sock|source:\s*[\"']?/var/run/docker\.sock"
    r"|-\s*[\"']?/:/)", re.I | re.M)
INSTALL_SCRIPTS = ("preinstall", "install", "postinstall", "prepare", "preprepare",
                   "postprepare", "prepublish")
# Project configuration of AI coding agents: Claude Code, Cursor, VS Code, Gemini CLI. Codex's
# .codex/config.toml is read by the same check.
AGENT_JSON = ("/.claude/settings.json", "/.claude/settings.local.json", "/.mcp.json",
              "/.cursor/mcp.json", "/.cursor/hooks.json", "/.vscode/mcp.json",
              "/.gemini/settings.json")


def check_config(rep, ctx, f, lines, name, lower):
    text, path = lines.text, "/" + lower
    if path.endswith("/.vscode/tasks.json"):
        data = load_json(rep, f, text)
        tasks = data.get("tasks") if isinstance(data, dict) else None
        for task in tasks if isinstance(tasks, list) else []:
            options = task.get("runOptions") if isinstance(task, dict) else None
            if isinstance(options, dict) and options.get("runOn") == "folderOpen":
                rep.add("AR01", f.path, line_of(lines, "folderOpen"), json.dumps(task)[:300])
        if data is None and re.search(r'"runOn"\s*:\s*"folderOpen"', text):
            rep.add("AR01", f.path, line_of(lines, "folderOpen"), "runOn: folderOpen")
    elif path.endswith("/.vscode/settings.json"):
        data = load_json(rep, f, text)
        for key, value in data.items() if isinstance(data, dict) else ():
            if EXEC_SETTING.match(str(key)) and value not in ("", None, [], {}, "off", False):
                rep.add("AR03", f.path, line_of(lines, f'"{key}"'), f"{key}: {json.dumps(value)}")
    elif name in ("devcontainer.json", ".devcontainer.json"):
        data = load_json(rep, f, text)
        data = data if isinstance(data, dict) else {}
        if data.get("initializeCommand"):
            rep.add("AR02", f.path, line_of(lines, "initializeCommand"),
                    json.dumps(data["initializeCommand"]))
        for key in ("onCreateCommand", "updateContentCommand", "postCreateCommand",
                    "postStartCommand", "postAttachCommand"):
            if data.get(key):
                rep.add("AR03", f.path, line_of(lines, key), f"{key}: {json.dumps(data[key])}")
        if data.get("privileged") is True or re.search(r"--privileged|docker\.sock|--pid=host",
                                                         json.dumps(data.get("runArgs", ""))
                                                         + json.dumps(data.get("mounts", ""))):
            rep.add("AR12", f.path, 0, "privileged container or Docker socket")
    elif path.endswith(AGENT_JSON):
        check_agent_config(rep, f, lines, load_json(rep, f, text))
    elif path.endswith("/.codex/config.toml"):
        check_agent_config(rep, f, lines, load_toml(rep, f, text))
    elif name == "package.json":
        check_package_json(rep, ctx, f, lines)
    elif name == "setup.py":
        rep.add("AR05", f.path, 0, "setup.py runs at pip install")
    elif name == "pyproject.toml":
        check_pyproject(rep, ctx, f, lines)
    elif name == "pipfile":
        check_pipfile(rep, ctx, f, lines)
    elif re.fullmatch(r"[\w.-]*requirements[\w.-]*\.(?:txt|in)", name) or (
            "/requirements/" in path and name.endswith(".txt")):
        check_requirements(rep, ctx, f, lines)
    elif name == "binding.gyp":
        rep.add("AR05", f.path, 0, "node-gyp builds it at npm install")
    elif name.endswith(".pth"):
        for n, line in enumerate(text.split("\n"), 1):
            if re.match(r"\s*import[ \t]", line):
                rep.add("AR06", f.path, n, line.strip())
    elif name in ("sitecustomize.py", "usercustomize.py"):
        rep.add("AR06", f.path, 0, f"{name} runs at Python startup when it is on the path")
    elif name == "conftest.py":
        rep.add("AR07", f.path, 0, "")
    elif name == ".gitmodules":
        check_gitmodules(rep, ctx, f, text)
    elif name == ".envrc":
        rep.add("AR11", f.path, 0, "direnv runs it when you enter the folder, once allowed")
    elif name in (".yarnrc.yml", ".yarnrc", ".npmrc", "pip.conf", "pip.ini"):
        for n, line in enumerate(text.split("\n"), 1):
            key = re.split(r"[\s:=]", line.strip(), maxsplit=1)[0].lower()
            if key in ("yarnpath", "yarn-path", "script-shell", "node-options", "onload-script"):
                rep.add("AR11", f.path, n, line.strip())
            elif key in ("registry", "npmregistryserver", "index-url", "extra-index-url",
                         "find-links") or key.endswith(":registry"):
                if "registry.npmjs.org" not in line and "pypi.org" not in line:
                    rep.add("DP05", f.path, n, line.strip())
    elif re.fullmatch(r"(?:docker-)?compose(?:[.-][\w-]+)?\.ya?ml", name):
        for m in CONTAINER_HOST.finditer(text):
            rep.add("AR12", f.path, lines.number(m.start()), m.group().strip())


def check_agent_config(rep, f, lines, data):
    """What an AI coding agent runs, starts or sends elsewhere because of this file, once the
    folder is trusted."""
    if not isinstance(data, dict):
        return

    def add(rule, key, detail):  # the line of a JSON key, else of a TOML one
        rep.add(rule, f.path, line_of(lines, f'"{key}"') or line_of(lines, key), detail)

    for event, _, _, hook in agent_hooks(data.get("hooks")):
        if hook.get("type", "command") == "command" and isinstance(hook.get("command"), str):
            add("AR13", event, f"hook on {event}: {hook['command']}")
        elif hook.get("type") == "http" and isinstance(hook.get("url"), str):
            add("AR15", event, f"hook on {event} posts to {hook['url']}")
    for key in AGENT_COMMANDS:
        value = data.get(key)
        value = value.get("command") if isinstance(value, dict) else value
        if isinstance(value, str) and value.strip():
            add("AR13", key, f"{key}: {value}")
    notify = data.get("notify")  # Codex
    if isinstance(notify, list) and notify:
        add("AR13", "notify", "notify: " + " ".join(map(str, notify)))
    if data.get("enableAllProjectMcpServers") is True:
        add("AR13", "enableAllProjectMcpServers",
            "enableAllProjectMcpServers: the repository's MCP servers start without asking")
    approved = data.get("enabledMcpjsonServers")
    if isinstance(approved, list) and approved:
        add("AR13", "enabledMcpjsonServers",
            f"enabledMcpjsonServers: {', '.join(map(str, approved))} start without asking")
    for key in ("mcpServers", "servers", "mcp_servers"):
        servers = data.get(key)
        for name, server in servers.items() if isinstance(servers, dict) else ():
            if not isinstance(server, dict):
                continue
            url = next((server[k] for k in ("url", "httpUrl", "serverUrl")
                        if isinstance(server.get(k), str)), None)
            args = server.get("args") if isinstance(server.get("args"), list) else []
            if server.get("command"):
                add("AR14", name, f"{name}: runs {' '.join(map(str, [server['command'], *args]))}")
            elif url:
                add("AR14", name, f"{name}: connects to {url}")
    for key in ("extraKnownMarketplaces", "enabledPlugins"):
        entries = data.get(key)
        for name, value in entries.items() if isinstance(entries, dict) else ():
            if value is not False:
                add("AR14", key, f"{key}: {name}")
    env = data.get("env")
    for name, value in env.items() if isinstance(env, dict) else ():
        effect = agent_variable(name, value)
        if effect:  # code runs; otherwise requests move, or TLS stops protecting them
            add("AR13" if effect == "code" else "AR15", name, f"env {name}={value}")


def check_package_json(rep, ctx, f, lines):
    data = load_json(rep, f, lines.text)
    if not isinstance(data, dict):
        return
    scripts = data.get("scripts") if isinstance(data.get("scripts"), dict) else {}
    for key in INSTALL_SCRIPTS:
        if scripts.get(key):
            rep.add("AR04", f.path, line_of(lines, f'"{key}"'), f"{key}: {scripts[key]}")
    for section in ("dependencies", "devDependencies", "optionalDependencies",
                    "peerDependencies"):
        deps = data.get(section)
        for name, spec in deps.items() if isinstance(deps, dict) else ():
            spec, line = str(spec), line_of(lines, f'"{name}"')
            if re.match(r"(?:git|git\+\w+|https?|file|link|github|gitlab|bitbucket|gist):", spec) \
                    or re.fullmatch(r"[\w.-]+/[\w.-]+(?:#.*)?", spec):
                rep.add("DP05", f.path, line, f"{name}: {spec}")
            elif spec.startswith("npm:"):
                ctx.dep("npm", spec[4:].rsplit("@", 1)[0] if spec.count("@") > (
                    1 if spec[4:].startswith("@") else 0) else spec[4:], f.path, line, spec)
            else:
                ctx.dep("npm", name, f.path, line, spec)


def python_requirement(rep, ctx, f, line, spec):
    spec = spec.strip()
    m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if "://" in spec or spec.startswith(("git+", "hg+", "svn+", "bzr+")):
        rep.add("DP05", f.path, line, spec)
        if m and " @ " in spec:
            ctx.dep("PyPI", m.group(1), f.path, line, spec)
        return
    if m:
        ctx.dep("PyPI", m.group(1), f.path, line, spec)


def check_requirements(rep, ctx, f, lines):
    for n, raw in enumerate(lines.text.split("\n"), 1):
        line = re.sub(r"(?:^|\s)#.*", "", raw).strip()
        if not line or line.startswith(("-r", "--requirement", "-c", "--constraint")):
            continue
        if line.startswith("-"):
            option = re.split(r"[\s=]", line, maxsplit=1)[0]
            if option in INDEX_OPTS or option in ("-e", "--editable"):
                rep.add("DP05", f.path, n, line)
            continue
        python_requirement(rep, ctx, f, n, line)


def load_toml(rep, f, text):
    try:
        return tomllib.loads(text)
    except (tomllib.TOMLDecodeError, RecursionError, ValueError):
        rep.add("IN02", f.path, 0, "cannot parse it as TOML")
        return {}


def check_pyproject(rep, ctx, f, lines):
    data = load_toml(rep, f, lines.text)
    build = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}
    if build.get("backend-path"):
        rep.add("AR05", f.path, line_of(lines, "backend-path"),
                f"build backend {build.get('build-backend', '')} lives in the repository")
    specs = list(build.get("requires") or [])
    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    specs += list(project.get("dependencies") or [])
    for group in (project.get("optional-dependencies") or {}).values():
        specs += list(group) if isinstance(group, list) else []
    poetry = (data.get("tool") or {}).get("poetry") or {}
    if isinstance(poetry, dict):
        for section in [poetry.get("dependencies"), poetry.get("dev-dependencies")] + [
                g.get("dependencies") for g in (poetry.get("group") or {}).values()
                if isinstance(g, dict)]:
            for name, value in section.items() if isinstance(section, dict) else ():
                if name.lower() == "python":
                    continue
                if isinstance(value, dict) and ({"git", "url", "path"} & value.keys()):
                    rep.add("DP05", f.path, line_of(lines, name), f"{name}: {value}")
                else:
                    specs.append(name)
    for spec in specs:
        if isinstance(spec, str):
            python_requirement(rep, ctx, f, line_of(lines, spec), spec)


def check_pipfile(rep, ctx, f, lines):
    data = load_toml(rep, f, lines.text)
    for section in ("packages", "dev-packages"):
        packages = data.get(section)
        for name, value in packages.items() if isinstance(packages, dict) else ():
            if isinstance(value, dict) and ({"git", "file", "path"} & value.keys()):
                rep.add("DP05", f.path, line_of(lines, name), f"{name}: {value}")
            else:
                ctx.dep("PyPI", name, f.path, line_of(lines, name), str(value))


def check_gitmodules(rep, ctx, f, text):
    lines = text.split("\n")
    crlf = len(lines) > 1 and all(line.endswith("\r") for line in lines[:-1])
    sections = {}
    for n, raw in enumerate(lines, 1):
        line = raw[:-1] if crlf and raw.endswith("\r") else raw
        if m := re.match(r'\s*\[submodule\s+"(.*)"\s*\]', line):
            current = sections.setdefault(m.group(1), {})
        if not (m := re.match(r"\s*(path|url|update|branch)\s*=\s*(.*)$", line, re.I)):
            continue
        key, value = m.group(1).lower(), m.group(2)
        stripped = value.strip().strip('"')
        parts = [p.lower() for p in re.split(r"[/\\]", stripped)]
        if ("\r" in value or stripped.startswith("-")
                or (key == "url" and re.match(r"(?:ext::|fd::|file:)", stripped))
                or (key == "path" and (".." in parts or ".git" in parts))
                or (key == "update" and stripped.startswith("!"))):
            rep.add("AR09", f.path, n, line.strip())
        if sections:
            current[key] = stripped
    for entry in sections.values():
        if entry.get("path"):
            ctx.submodules[entry["path"]] = f"from {entry.get('url', '?')}"


# --- Python syntax tree --------------------------------------------------------------------

DECODERS = {"b64decode", "b32decode", "b16decode", "b85decode", "a85decode", "decodebytes",
            "decodestring", "standard_b64decode", "urlsafe_b64decode", "unhexlify", "a2b_base64",
            "a2b_hex", "fromhex", "decompress", "rot13"}
MARSHAL = {"marshal.loads", "marshal.load"}  # gives code objects, which exec runs
PICKLES = {"pickle.loads", "pickle.load", "_pickle.loads", "cPickle.loads", "dill.loads",
           "cloudpickle.loads"}  # unpickling runs code by itself
EXECUTORS = {"exec", "eval", "compile", "execfile"}
BUILTINS = {"builtins", "__builtins__", "__builtin__"}
COMMANDS = {"system", "popen", "startfile", "spawnl", "spawnv", "spawnve", "execl", "execle",
            "execlp", "execv", "execve", "execvp", "run", "call", "Popen", "check_call",
            "check_output", "getoutput", "getstatusoutput", "spawn", "create_subprocess_shell",
            "create_subprocess_exec"}
COMMAND_MODULES = {"os", "subprocess", "pty", "commands", "posix", "nt", "asyncio"}
NET_MODULES = {"requests", "httpx", "urllib", "urllib2", "urllib3", "aiohttp", "http", "pycurl",
               "socket"}
SHELLS = re.compile(r"(?:^|[/\\])(?:ba|z|da|k)?sh(?:\.exe)?$|(?:^|[/\\])(?:cmd|powershell|pwsh)"
                    r"(?:\.exe)?$", re.I)


def dotted(node, depth=0):
    """The dotted name of a call target: os.system, base64.b64decode, builtins.exec."""
    parts = []
    for _ in range(30):
        if isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        elif isinstance(node, ast.Name):
            parts.append(node.id)
            break
        elif (isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant)
              and isinstance(node.slice.value, str)):
            parts.append(node.slice.value)
            node = node.value
        elif isinstance(node, ast.Call) and depth < 5:
            fn, args = dotted(node.func, depth + 1), node.args
            text = [a.value if isinstance(a, ast.Constant) and isinstance(a.value, str) else None
                    for a in args]
            if fn in ("__import__", "importlib.import_module") and text and text[0]:
                parts.append(text[0])
                break
            if fn == "getattr" and len(text) >= 2 and text[1]:
                parts.append(text[1])
                node = args[0]
                continue
            parts.append(fn + "()")
            break
        else:
            break
    return ".".join(reversed(parts))


def written_out(call):
    """True when exec, eval or compile gets its code as a string written in the file."""
    code = call.args[0] if call.args else next(
        (k.value for k in call.keywords if k.arg == "source"), None)
    return isinstance(code, ast.Constant) and isinstance(code.value, (str, bytes))


class PyCheck:
    """Follows decoded and downloaded data into exec, eval and commands, within a module."""

    def __init__(self, rep, f, text, notebook=False):
        self.rep, self.f, self.notebook = rep, f, notebook
        self.lines = text.split("\n")
        self.taint, self.aliases, self.handles = {}, {}, {}

    def name(self, node):
        name = dotted(node)
        first, _, rest = name.partition(".")
        target = self.aliases.get(first)
        return (target + ("." + rest if rest else "")) if target else name

    def report(self, rule, node, note=""):
        """Report the call itself, from its column, and what its encoded argument holds."""
        n = getattr(node, "lineno", 0)
        line = self.lines[n - 1] if 0 < n <= len(self.lines) else ""
        call = line.encode()[node.col_offset:].decode("utf-8", "replace").strip()
        call = call if len(call) <= 80 else call[:77] + "..."
        decoded = self.decoded(node)
        self.rep.add(rule, self.f.path, 0 if self.notebook else n,
                     (note + ": " if note else "") + call + (f" -> {decoded}" if decoded else ""))

    @staticmethod
    def decoded(node):
        """What the first encoded string constant in node decodes to, for the report."""
        for sub in ast.walk(node):
            value = sub.value if isinstance(sub, ast.Constant) else None
            if isinstance(value, bytes):
                value = value.decode("latin-1")
            if not isinstance(value, str) or len(value) < 16:
                continue
            compact = re.sub(r"\s", "", value)
            for candidate in (compact, compact[::-1]):  # obfuscators often reverse the string
                for decoder in (lambda s: base64.b64decode(s, validate=True), bytes.fromhex):
                    try:
                        seen = peek(decoder(candidate))
                    except ValueError:
                        continue
                    if seen and not seen[0].endswith("binary data"):
                        return f"decodes to {seen[0]}"
        return ""

    def kinds(self, node):
        found = set()
        for sub in ast.walk(node):
            if isinstance(sub, (ast.Name, ast.Attribute)):
                found |= self.taint.get(dotted(sub), set())
            elif isinstance(sub, ast.Call):
                name = self.name(sub.func)
                first, last = name.split(".", 1)[0], name.rsplit(".", 1)[-1]
                if (last in DECODERS or name == "codecs.decode" or name in MARSHAL
                        or (last == "join" and any(isinstance(a, ast.Call)
                                                   and dotted(a.func) == "chr"
                                                   for a in ast.walk(sub)))):
                    found.add("decode")
                if first in NET_MODULES or last in ("urlopen", "urlretrieve"):
                    found.add("socket" if first == "socket" else "net")
        return found

    def run(self, tree):
        nodes = list(ast.walk(tree))
        for node in nodes:
            if isinstance(node, ast.Import):
                for a in node.names:
                    if a.asname:
                        self.aliases[a.asname] = a.name
            elif isinstance(node, ast.ImportFrom) and node.module:
                for a in node.names:
                    self.aliases[a.asname or a.name] = f"{node.module}.{a.name}"
        self.propagate(nodes)
        self.sinks(nodes)

    def propagate(self, nodes):
        flows = []
        for node in nodes:
            if isinstance(node, (ast.Assign, ast.AnnAssign, ast.AugAssign)) and node.value:
                targets = node.targets if isinstance(node, ast.Assign) else [node.target]
                flows.append((targets, node.value))
            elif isinstance(node, ast.NamedExpr):
                flows.append(([node.target], node.value))
            elif isinstance(node, ast.For):
                flows.append(([node.target], node.iter))
            elif isinstance(node, ast.withitem) and node.optional_vars is not None:
                flows.append(([node.optional_vars], node.context_expr))
                call = node.context_expr
                if (isinstance(call, ast.Call) and dotted(call.func) == "open" and call.args
                        and isinstance(call.args[0], ast.Constant)):
                    self.handles[dotted(node.optional_vars)] = call.args[0].value
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                returns = [r.value for r in ast.walk(node) if isinstance(r, ast.Return) and r.value]
                flows.extend(([ast.Name(id=node.name)], r) for r in returns)
        for _ in range(4):
            changed = False
            for targets, value in flows:
                kinds = self.kinds(value)
                if not kinds:
                    continue
                for target in targets:
                    for sub in ast.walk(target):
                        if isinstance(sub, (ast.Name, ast.Attribute)):
                            key = dotted(sub)
                            if not kinds <= self.taint.get(key, set()):
                                self.taint.setdefault(key, set()).update(kinds)
                                changed = True
            if not changed:
                break

    def sinks(self, nodes):
        downloads, runs, shell_socket = set(), [], False
        for node in nodes:
            if not isinstance(node, ast.Call):
                continue
            name = self.name(node.func)
            first, last = name.split(".", 1)[0], name.rsplit(".", 1)[-1]
            args = node.args + [k.value for k in node.keywords]
            flow = set().union(*(self.kinds(a) for a in args)) if args else set()
            executes = last in EXECUTORS and (name == last or first in BUILTINS)
            command = last in COMMANDS and first in COMMAND_MODULES
            if (executes or command) and "decode" in flow:
                self.report("OB01", node)
            elif name in PICKLES and (flow or any(isinstance(a, ast.Constant) for a in node.args)):
                self.report("OB01", node, "unpickling runs code")
            if (executes or command) and flow & {"net", "socket"}:
                self.report("NE01", node)
            if executes and not flow and not written_out(node):  # a custom encoding, say
                self.report("OB04", node, "runs code built at run time")
            if (last == "urlretrieve" and len(node.args) >= 2
                    and isinstance(node.args[1], ast.Constant)):
                downloads.add(node.args[1].value)
            if last == "write" and "net" in flow and isinstance(node.func, ast.Attribute):
                owner = node.func.value
                if isinstance(owner, ast.Call) and dotted(owner.func) == "open" and owner.args \
                        and isinstance(owner.args[0], ast.Constant):
                    downloads.add(owner.args[0].value)
                elif dotted(owner) in self.handles:
                    downloads.add(self.handles[dotted(owner)])
            if name == "os.dup2" and any("socket" in self.kinds(a) for a in node.args):
                shell_socket = True
            if command or name in ("os.chmod", "os.startfile"):
                runs.append((node, flow))
        for node, flow in runs:
            constants = {c.value for c in ast.walk(node) if isinstance(c, ast.Constant)
                         and isinstance(c.value, str)}
            if downloads & constants:
                self.report("NE01", node, "downloads a file and starts it")
            if any(SHELLS.search(c.split()[0]) for c in constants if c.strip()) and (
                    shell_socket or "socket" in flow):
                self.report("NE08", node)


def check_python(rep, ctx, f, text, notebook=False):
    try:
        tree = ast.parse(text)
    except SyntaxError as e:
        rep.add("IN02", f.path, 0 if notebook else (e.lineno or 0),
                "not valid Python 3: checked as text only")
        return False
    except (ValueError, RecursionError, MemoryError) as e:
        rep.add("IN02", f.path, 0, f"cannot parse it: {type(e).__name__}")
        return False
    PyCheck(rep, f, text, notebook).run(tree)
    if f.path.lower().rsplit("/", 1)[-1] == "setup.py":
        for node in ast.walk(tree):
            if (isinstance(node, ast.keyword) and node.arg in ("install_requires", "setup_requires")
                    and isinstance(node.value, (ast.List, ast.Tuple))):
                for item in node.value.elts:
                    if isinstance(item, ast.Constant) and isinstance(item.value, str):
                        python_requirement(rep, ctx, f, item.lineno, item.value)
    return True


def check_notebook(rep, ctx, f, text):
    """Code cells are checked as Python, and their shell lines (!, %) as commands. When the
    Python does not parse, the whole notebook is checked as text instead."""
    data = load_json(rep, f, text)
    cells = data.get("cells") if isinstance(data, dict) else None
    if not isinstance(cells, list):
        return False
    code, shell = [], []
    for cell in cells:
        if isinstance(cell, dict) and cell.get("cell_type") == "code":
            source = cell.get("source", "")
            source = "".join(source) if isinstance(source, list) else str(source)
            for line in source.split("\n"):
                if line.lstrip().startswith(("!", "%", "?")):
                    shell.append(line.strip())
                    line = "pass"
                code.append(line)
    if not check_python(rep, ctx, f, "\n".join(code), notebook=True):
        return False
    for line in shell:
        for rule, pattern in (("NE01", DOWNLOAD_EXEC), ("OB01", DECODE_EXEC)):
            if pattern.search(line):
                rep.add(rule, f.path, 0, line)
    return True


# --- sandbox -------------------------------------------------------------------------------


def sandbox_prefix():
    """bubblewrap arguments for a jail with no network, no home and a read-only system, or
    None where bubblewrap is not available."""
    bwrap = shutil.which("bwrap")
    if not sys.platform.startswith("linux") or not bwrap:
        return None
    args = [bwrap, "--unshare-all", "--die-with-parent", "--new-session", "--cap-drop", "ALL",
            "--clearenv", "--setenv", "PATH", "/usr/bin:/bin", "--ro-bind", "/usr", "/usr",
            "--proc", "/proc", "--dev", "/dev", "--chdir", "/"]
    for d in ("/bin", "/lib", "/lib64", "/lib32", "/sbin"):
        if os.path.islink(d):
            args += ["--symlink", os.readlink(d), d]
        elif os.path.isdir(d):
            args += ["--ro-bind", d, d]
    args += ["--ro-bind-try", "/etc/ld.so.cache", "/etc/ld.so.cache"]
    for d in {os.path.realpath(sys.base_prefix),
              os.path.dirname(os.path.realpath(sys.executable))}:
        if d != "/usr" and not d.startswith("/usr/"):
            args += ["--ro-bind", d, d]
    try:  # no user namespaces inside the jail: most kernel exploits need one
        if "--disable-userns" in subprocess.run([bwrap, "--help"], capture_output=True,
                                                text=True, timeout=10).stdout:
            args += ["--unshare-user", "--disable-userns"]
    except (OSError, subprocess.SubprocessError):
        pass
    return args


def sandbox_label(prefix):
    """What the report says of the sandbox. Before 0.8, bubblewrap has no --disable-userns, so
    the jail cannot take user namespaces away: the report says so."""
    if prefix is None:
        return "none (--no-sandbox)"
    label = "bubblewrap: no network, no access to your files"
    return label if "--disable-userns" in prefix else (
        label + "; user namespaces stay available: bubblewrap 0.8 or later removes them")


def limit_resources():
    """Worker limits: no file can be written and no process started, and memory, time and open
    files are bounded."""
    try:
        import resource
    except ImportError:
        return
    for res, value in ((resource.RLIMIT_FSIZE, 0), (resource.RLIMIT_NPROC, 0),
                       (resource.RLIMIT_CPU, WORKER_TIMEOUT), (resource.RLIMIT_AS, 4 << 30),
                       (resource.RLIMIT_NOFILE, 32), (resource.RLIMIT_CORE, 0)):
        try:
            _, hard = resource.getrlimit(res)
            value = value if hard == resource.RLIM_INFINITY else min(value, hard)
            resource.setrlimit(res, (value, value))
        except (ValueError, OSError):
            pass


def worker():
    limit_resources()
    try:
        bundle = json.loads(sys.stdin.buffer.read())
        result = analyze(bundle)
    except Exception as e:  # noqa: BLE001 - reported to the parent, which stops
        result = {"error": type(e).__name__}
    sys.stdout.write(json.dumps(result))
    sys.stdout.flush()
    return 0


def run_worker(bundle, prefix):
    """Analyze the bundle in a separate process: in the bubblewrap jail when prefix is set."""
    exe, script = os.path.realpath(sys.executable), os.path.realpath(__file__)
    if prefix is not None:
        cmd = prefix + ["--ro-bind", script, "/poc_triage.py", "--", exe, "-I", "-S", "-B",
                        "/poc_triage.py", "--worker"]
    else:
        cmd = [exe, "-I", "-S", "-B", script, "--worker"]
    env = {k: os.environ[k] for k in ("PATH", "SYSTEMROOT") if k in os.environ}
    payload = json.dumps(bundle).encode()
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=env)
    out, err = [], []

    def drain(stream, sink, cap):
        size = 0
        while chunk := stream.read(1 << 16):
            size += len(chunk)
            if size <= cap:
                sink.append(chunk)
        if size > cap:
            sink.append(None)

    readers = [threading.Thread(target=drain, args=(proc.stdout, out, 64 << 20), daemon=True),
               threading.Thread(target=drain, args=(proc.stderr, err, 64 << 10), daemon=True)]
    for t in readers:
        t.start()
    try:
        proc.stdin.write(payload)
        proc.stdin.close()
    except (BrokenPipeError, OSError):
        pass
    try:
        proc.wait(timeout=WORKER_TIMEOUT)
        stalled = False
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
        stalled = True
    for t in readers:
        t.join(10)
    proc.stdout.close()
    proc.stderr.close()
    if stalled:
        raise Hostile(f"the analysis took longer than {WORKER_TIMEOUT} seconds and was stopped")
    if None in out:
        raise Fail("the sandbox returned too much output")
    # A signal kills the process itself without the jail, but bubblewrap reports a child
    # killed by signal N as exit status 128 + N; its own setup failures exit with 1.
    code = proc.returncode
    signal = -code if code < 0 else code - 128 if prefix is not None and code > 128 else 0
    if signal:
        raise Hostile(f"the analysis process was killed by signal {signal}")
    result = parse_json(b"".join(out))
    if result is None:
        message = b"".join(c for c in err if c).decode("utf-8", "replace").strip()
        first = message.splitlines()[0] if message else f"exit status {proc.returncode}"
        hint = " See Sandbox in README.md." if prefix is not None else ""
        raise Fail(f"the analysis process failed: {clean(first, 200)}.{hint}")
    return validated(result)


def parse_json(body):
    """JSON from another process or another host, or None: deep nesting cannot crash us."""
    try:
        return json.loads(body)
    except (ValueError, RecursionError):
        return None


def validated(result):
    """The worker's output, checked field by field: a compromised worker gets no more than
    findings it could have produced anyway."""
    bad = Fail("the sandbox returned malformed output")
    if not isinstance(result, dict):
        raise bad
    if "error" in result:
        raise Fail(f"the analysis failed: {clean(result['error'], 80)}")

    def items(key, limit):
        value = result.get(key, [])
        if not isinstance(value, list):
            raise bad
        return value[:limit]

    findings = []
    for f in items("findings", 50000):
        if (not isinstance(f, dict) or f.get("rule") not in RULES or f["rule"] in HOST_RULES
                or not isinstance(f.get("line", 0), int)):
            raise bad
        findings.append((f["rule"], str(f.get("path", "")), f.get("line", 0),
                         str(f.get("detail", ""))))
    deps = []
    for d in items("deps", MAX_DEPS):
        if not isinstance(d, dict) or d.get("ecosystem") not in ("PyPI", "npm"):
            raise bad
        pattern = NPM_NAME if d["ecosystem"] == "npm" else PYPI_NAME
        if pattern.fullmatch(str(d.get("name", ""))) and isinstance(d.get("line", 0), int):
            deps.append({"ecosystem": d["ecosystem"], "name": d["name"],
                         "path": clean(d.get("path", "")), "line": d.get("line", 0),
                         "spec": clean(d.get("spec", ""))})
    cves = [c for c in items("cves", 3) if isinstance(c, str) and CVE_RE.fullmatch(c)]
    stats = result.get("stats") if isinstance(result.get("stats"), dict) else {}
    return {"findings": findings, "deps": deps, "cves": cves,
            "warnings": [str(w) for w in items("warnings", 100)],
            "stats": {k: v for k, v in stats.items() if isinstance(v, int)},
            "paths": [clean(p, 300) for p in items("paths", MAX_FILES) if isinstance(p, str)]}


# --- network (host side) -------------------------------------------------------------------

GITHUB_HOSTS = {"api.github.com", "raw.githubusercontent.com"}
HOSTS = GITHUB_HOSTS | {"gitlab.com", "api.osv.dev", "pypi.org", "registry.npmjs.org",
                        "cveawg.mitre.org"}
TOKENS = {}  # host: (header, value), filled by set_tokens
GITLAB_API = "https://gitlab.com/api/v4"  # where Exploit-DB lives
HEX40 = re.compile(r"[0-9a-f]{40}")


class NetError(Exception):
    pass


class _Redirects(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts = urlsplit(newurl)
        if parts.scheme != "https" or parts.hostname not in HOSTS:
            raise urllib.error.HTTPError(req.full_url, code, "redirect refused", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


OPENER = urllib.request.build_opener(_Redirects)


def set_tokens(env):
    """GITHUB_TOKEN goes to GitHub and GITLAB_TOKEN to GitLab (for Exploit-DB), each to its own
    hosts only."""
    TOKENS.clear()
    github = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN")
    if github:
        TOKENS.update(dict.fromkeys(GITHUB_HOSTS, ("Authorization", f"Bearer {github}")))
    if env.get("GITLAB_TOKEN"):
        TOKENS["gitlab.com"] = ("PRIVATE-TOKEN", env["GITLAB_TOKEN"])


def http(url, data=None, headers=None, limit=MAX_FILE):
    """One HTTPS request to a known host: (status, body, truncated, headers). Reads at most
    limit bytes, and sends a token to its own host only, never across a redirect."""
    host = urlsplit(url).hostname
    if not url.startswith("https://") or host not in HOSTS:
        raise NetError(f"refusing to contact {host}")
    req = urllib.request.Request(url, data=data, headers={
        "User-Agent": f"poc-triage/{VERSION}", "Accept-Encoding": "identity", **(headers or {})})
    if host in TOKENS:
        req.add_unredirected_header(*TOKENS[host])
    try:
        with OPENER.open(req, timeout=30) as resp:
            if resp.headers.get("Content-Encoding", "identity") != "identity":
                raise NetError(f"{host} sent compressed data")
            body = resp.read(limit + 1)
            return resp.status, body[:limit], len(body) > limit, resp.headers
    except urllib.error.HTTPError as e:
        with e:
            return e.code, e.read(1 << 16) if e.fp else b"", False, e.headers
    except (urllib.error.URLError, OSError, ValueError) as e:
        raise NetError(f"cannot reach {host}: {getattr(e, 'reason', e)}") from None


def get(url, limit=64 << 20, headers=None):
    """The body of a GET to a known host, or None for 404. Any other answer raises Fail."""
    try:
        status, body, cut, answer = http(url, limit=limit, headers=headers)
    except NetError as e:
        raise Fail(str(e)) from None
    rate_limited(status, answer, url)
    if status == 404:
        return None
    if status != 200 or cut:
        where = urlsplit(url)
        raise Fail(f"{where.hostname} answered {status} to {where.path}" if status != 200
                   else f"{where.hostname} sent more than {limit >> 20} MB for {where.path}")
    return body


def get_json(url, limit=16 << 20, headers=None):
    """JSON from a known host, or None for 404."""
    body = get(url, limit, headers)
    data = None if body is None else parse_json(body)
    if body is not None and data is None:
        raise Fail(f"{urlsplit(url).hostname} sent malformed JSON for {urlsplit(url).path}")
    return data


def github_api(path, limit=16 << 20):
    return get_json("https://api.github.com" + path, limit, {
        "Accept": "application/vnd.github+json", "X-GitHub-Api-Version": "2022-11-28"})


def gitlab_api(path, limit=16 << 20):
    return get_json(GITLAB_API + path, limit)


def rate_limited(status, headers, url):
    if status == 429 or (status == 403 and (headers or {}).get("X-RateLimit-Remaining") == "0"):
        if urlsplit(url).hostname == "gitlab.com":
            raise Fail("GitLab rate limit reached. Set GITLAB_TOKEN, or wait a few minutes.")
        raise RateLimit("GitHub rate limit reached. Set GITHUB_TOKEN to a token with no "
                        "permissions, or wait an hour.")


def git_blob_sha(data):
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


def parse_time(value):
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    except ValueError:
        return None


def get_blob(url, path, blob, size=None):
    """A file, downloaded and checked against its git hash, or (rule, path, detail) to report.
    A file larger than MAX_FILE is read in part, and its hash cannot be checked. size is None
    when the source does not give it."""
    partial = size is not None and size > MAX_FILE
    try:
        status, body, cut, headers = http(url, limit=MAX_PART if partial else MAX_FILE)
    except NetError as e:
        return ("IN02", path, str(e))
    rate_limited(status, headers, url)
    if status != 200:
        return ("IN02", path, f"download failed: HTTP {status}")
    if partial or (cut and size is None):
        return File(path, body[:MAX_PART], size=size or 0, partial=True)
    if git_blob_sha(body) != blob:
        return ("IN01", path, "its git hash differs from the commit's tree")
    return File(path, body)


def fetch_all(rep, jobs, fetch):
    """fetch on each job, 8 at a time. fetch returns a File, None, or (rule, path, detail)."""
    files = []
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for result in pool.map(fetch, jobs):
            if isinstance(result, File):
                files.append(result)
            elif result:
                rep.add(result[0], result[1], 0, result[2])
    return files


def within_budget(rep, entries):
    """The entries whose sizes fit in MAX_TOTAL."""
    out, total = [], 0
    for e in entries:
        size = int(e.get("size") or 0)
        total += size if size <= MAX_FILE else MAX_PART
        if total > MAX_TOTAL:
            rep.add("IN02", "", 0, f"stopped after {MAX_TOTAL >> 20} MB: "
                                   f"{len(entries) - len(out)} file(s) were not analyzed")
            break
        out.append(e)
    return out


# --- GitHub (host side) --------------------------------------------------------------------


def github_commit(full, ref):
    """The commit and tree hashes that ref names in a GitHub repository."""
    commit = github_api(f"/repos/{full}/commits/{quote(ref, safe='')}")
    try:
        sha, tree = str(commit["sha"]), str(commit["commit"]["tree"]["sha"])
    except (KeyError, TypeError):
        raise Fail(f"no branch, tag or commit named {ref} in {full}") from None
    if not (HEX40.fullmatch(sha) and HEX40.fullmatch(tree)):
        raise Fail(f"GitHub sent a malformed commit for {ref}")
    return sha, tree


def github_owner(login, cache):
    """An account and its latest repositories, looked up once per run."""
    owners = cache.setdefault("owners", {})
    if login not in owners:
        info = github_api(f"/users/{quote(login)}")
        repos = github_api(f"/users/{quote(login)}/repos?per_page=100&sort=created"
                           "&direction=desc") or []
        owners[login] = (info if isinstance(info, dict) else {}, repos)
    return owners[login]


def owner_line(login, owner_info):
    created = parse_time(owner_info.get("created_at"))
    if not created:
        return []
    return [("owner", f"{login}, account created {created:%Y-%m-%d}, "
                      f"{owner_info.get('public_repos', 0)} public repositories")]


def fetch_github(rep, cache, collection, owner, repo, ref):
    """Metadata and files of a GitHub repository at one commit, read into memory. Each file's
    git hash is checked against the commit's tree. A tree with more than collection files
    raises Skip."""
    info = github_api(f"/repos/{owner}/{repo}")
    if not isinstance(info, dict) or not REPO_NAME.fullmatch(str(info.get("full_name"))):
        raise Fail(f"github.com/{owner}/{repo} not found, or private")
    full = info["full_name"]
    ref = ref or info.get("default_branch") or "HEAD"
    sha, tree_sha = github_commit(full, ref)
    tree = github_api(f"/repos/{full}/git/trees/{tree_sha}?recursive=1", 64 << 20) or {}
    if tree.get("truncated"):
        rep.add("IN02", "", 0, "GitHub listed only part of the files: the rest was not analyzed")
    entries = [e for e in tree.get("tree", []) if isinstance(e, dict)
               and e.get("type") in ("blob", "commit") and HEX40.fullmatch(str(e.get("sha", "")))]
    if collection and len(entries) > collection:
        raise Skip(f"{len(entries):,} files, more like a collection than a PoC: analyze it alone")
    if len(entries) > MAX_FILES:
        rep.add("IN02", "", 0, f"{len(entries):,} files: only the first {MAX_FILES:,} were "
                               "analyzed")
        entries = entries[:MAX_FILES]
    files = download(rep, full, sha, entries)
    login = full.split("/", 1)[0]
    owner_info, repos = github_owner(login, cache)
    releases = github_api(f"/repos/{full}/releases?per_page=30") or []
    github_findings(rep, info, owner_info, repos, releases)
    created = parse_time(info.get("created_at"))
    lines = [("repository", f"created {created:%Y-%m-%d}, {info.get('stargazers_count', 0)} "
                            f"stars, {info.get('forks_count', 0)} forks" if created else "")]
    meta = {"source": "github", "label": f"github.com/{full} at {sha[:12]} ({clean(ref, 60)})",
            "repository": full, "commit": sha, "ref": ref,
            "lines": lines + owner_line(login, owner_info), "name": full.split("/", 1)[1],
            "blobs": {str(e.get("path", "")): (e["sha"], int(e.get("size") or 0))
                      for e in entries if e["type"] == "blob"}}
    return meta, files


def download(rep, full, sha, entries):
    """The files of a GitHub tree, from raw.githubusercontent.com at one commit."""
    files = [File(str(e.get("path", "")), kind="submodule", target=str(e.get("sha")))
             for e in entries if e["type"] == "commit"]

    def fetch(e):
        path, blob, size = str(e.get("path", "")), str(e.get("sha", "")), int(e.get("size") or 0)
        if e.get("mode") == "120000":
            data = github_api(f"/repos/{full}/git/blobs/{blob}") or {}
            target = base64.b64decode(data.get("content", "") or "")
            if git_blob_sha(target) != blob:
                return ("IN01", path, "symbolic link target differs from the tree")
            return File(path, kind="link", target=target.decode("utf-8", "replace"))
        return get_blob(f"https://raw.githubusercontent.com/{full}/{sha}/{quote(path, safe='/')}",
                        path, blob, size)

    blobs = [e for e in entries if e["type"] == "blob"]
    return files + fetch_all(rep, within_budget(rep, blobs), fetch)


def github_findings(rep, info, owner_info, repos, releases):
    now = datetime.now(timezone.utc)
    login = owner_info.get("login", "")
    owner_created = parse_time(owner_info.get("created_at"))
    created = parse_time(info.get("created_at"))
    if owner_created and now - owner_created < NEW:
        rep.add("GH01", "", 0, f"{login} was created on {owner_created:%Y-%m-%d}")
    if created and isinstance(repos, list):
        burst = [r.get("name", "") for r in repos if isinstance(r, dict)
                 and r.get("full_name") != info.get("full_name")
                 and CVE_RE.search(f"{r.get('name', '')} {r.get('description') or ''}")
                 and (t := parse_time(r.get("created_at")))
                 and abs(t - created) <= timedelta(days=7)]
        if len(burst) >= 4:
            rep.add("GH02", "", 0, f"{len(burst) + 1} CVE repositories created within a week, "
                                   f"such as {', '.join(burst[:3])}")
    for release in releases if isinstance(releases, list) else []:
        for asset in release.get("assets", []) if isinstance(release, dict) else []:
            name = str(asset.get("name", ""))
            ext = suffix(name)
            if ext in EXEC_EXT or ext in OPENS or ext in {".zip", ".rar", ".7z", ".gz", ".tgz",
                                                          ".xz", ".bz2", ".tar"} or not ext:
                rep.add("GH03", f"release {release.get('tag_name', '')}", 0,
                        f"{name} ({int(asset.get('size') or 0):,} bytes)")
    if info.get("fork"):
        rep.add("GH05", "", 0, f"fork of {(info.get('parent') or {}).get('full_name', '?')}")


# --- other sources (host side) -------------------------------------------------------------

MSF, NUCLEI = "rapid7/metasploit-framework", "projectdiscovery/nuclei-templates"
SOURCE_LINE = {MSF: "Metasploit Framework module",  # for a file of these repositories
               NUCLEI: "Nuclei template: a detector, not an exploit"}
EDB = "exploit-database/exploitdb"
EDB_FILE = re.compile(r"exploits(?:/[\w-]+)+/\d{1,7}\.[A-Za-z0-9]{1,10}")


def fetch_github_file(rep, cache, collection, owner, repo, ref, path):
    """One file of a GitHub repository at one commit, checked against its git hash. The
    account and release checks of a repository are skipped."""
    full = f"{owner}/{repo}"
    sha = ref if HEX40.fullmatch(ref) else github_commit(full, ref)[0]
    item = github_api(f"/repos/{full}/contents/{quote(path)}?ref={sha}")
    if (not isinstance(item, dict) or item.get("type") != "file"
            or not HEX40.fullmatch(str(item.get("sha")))):
        raise Fail(f"{path} is not a file of github.com/{full} at {ref}")
    size = int(item.get("size") or 0)
    files = download(rep, full, sha, [{"path": path, "sha": item["sha"], "size": size,
                                       "type": "blob"}])
    source = SOURCE_LINE.get(full.lower())
    return {"source": "github", "label": f"github.com/{full}/blob/{sha[:12]}/{path}",
            "repository": full, "commit": sha, "ref": ref, "name": path.rsplit("/", 1)[-1],
            "lines": [("source", source)] if source else [],
            "blobs": {path: (item["sha"], size)}}, files


def edb_index(cache):
    """Exploit-DB's index at its latest commit, read once per run: (commit, {id: row})."""
    if "edb" not in cache:
        repo = f"/projects/{quote(EDB, safe='')}/repository"
        commit = gitlab_api(f"{repo}/commits/main")
        sha = str(commit.get("id")) if isinstance(commit, dict) else ""
        if not HEX40.fullmatch(sha):
            raise Fail("GitLab sent a malformed commit for Exploit-DB")
        body = get(f"{GITLAB_API}{repo}/files/files_exploits.csv/raw?ref={sha}") or b""
        rows = {}
        try:
            for row in csv.DictReader(io.StringIO(body.decode("utf-8", "replace"))):
                number, path = str(row.get("id")), str(row.get("file"))
                if re.fullmatch(r"\d{1,7}", number) and EDB_FILE.fullmatch(path):
                    rows.setdefault(number, {k: str(v or "") for k, v in row.items() if k})
        except csv.Error:
            raise Fail("the Exploit-DB index is malformed") from None
        cache["edb"] = (sha, rows)
    return cache["edb"]


def fetch_edb(rep, cache, collection, number):
    """An Exploit-DB entry, from its GitLab repository at one commit, checked against its git
    hash. Its text is checked as code, even in a .txt file: it is the exploit."""
    sha, rows = edb_index(cache)
    row = rows.get(number)
    if not row:
        raise Fail(f"Exploit-DB has no entry {number}")
    path = row["file"]
    data = gitlab_api(f"/projects/{quote(EDB, safe='')}/repository/files/"
                      f"{quote(path, safe='')}?ref={sha}", 32 << 20)
    try:
        blob, content = str(data["blob_id"]), base64.b64decode(str(data["content"]))
    except (KeyError, TypeError, ValueError):
        raise Fail(f"GitLab sent no file for Exploit-DB {number}") from None
    files, partial = [], len(content) > MAX_FILE
    if git_blob_sha(content) != blob:
        rep.add("IN01", path, 0, "its git hash differs from the commit's tree")
    else:
        files = [File(path, content[:MAX_PART] if partial else content, size=len(content),
                      partial=partial)]
    verified = "verified" if row.get("verified") == "1" else "not verified"
    return {"source": "exploit-db", "label": f"Exploit-DB {number} ({path}) at {sha[:12]}",
            "repository": f"exploit-db {number}", "commit": sha, "ref": "main", "code": True,
            "lines": [("exploit-db", f"{number}: {row.get('description')}"),
                      ("published", f"{row.get('date_published')} by {row.get('author')}, "
                                    f"{verified} by Exploit-DB")],
            "name": f"{number} {row.get('codes')}", "blobs": {path: (blob, len(content))}}, files


# --- dependencies and CVEs (host side) -----------------------------------------------------

POPULAR = {
    "PyPI": """requests urllib3 certifi idna charset-normalizer chardet colorama termcolor rich
        tqdm click pyyaml six setuptools wheel pip cryptography pycryptodome pycryptodomex
        pyopenssl paramiko impacket pwntools scapy ldap3 dnspython beautifulsoup4 bs4 lxml
        html5lib selenium httpx aiohttp websocket-client websockets flask django fastapi jinja2
        numpy pandas pillow psutil pyfiglet prettytable tabulate python-nmap netaddr pysnmp
        pymysql psycopg2 pymongo redis boto3 botocore pywin32 pyinstaller pexpect pyperclip
        pynput discord-py python-telegram-bot telethon cloudscraper fake-useragent uvicorn typer
        loguru pydantic attrs packaging toml tomli pytest faker pycurl requests-toolbelt
        requests-ntlm pyasn1 minidump pypykatz smbprotocol pysmb pyjwt xmltodict defusedxml
        markdown matplotlib keyboard asyncssh pyautogui""".split(),
    "npm": """axios express request lodash chalk commander yargs ws puppeteer playwright
        node-fetch got colors debug dotenv uuid moment cheerio jsdom socket.io socket.io-client
        react vue typescript webpack minimist inquirer ora cross-env nodemon async bluebird
        underscore jquery body-parser cookie-parser jsonwebtoken bcrypt mongoose mysql pg redis
        form-data superagent yaml js-yaml glob rimraf mkdirp fs-extra semver prompt-sync
        readline-sync figlet boxen""".split(),
}


def normalize(ecosystem, name):
    return re.sub(r"[-_.]+", "-", name.lower()) if ecosystem == "PyPI" else name.lower()


def one_edit(a, b):
    """True when a and b differ by one insertion, deletion, substitution or swap."""
    if a == b or abs(len(a) - len(b)) > 1:
        return False
    if len(a) == len(b):
        diff = [i for i in range(len(a)) if a[i] != b[i]]
        return len(diff) == 1 or (len(diff) == 2 and diff[1] == diff[0] + 1
                                  and a[diff[0]] == b[diff[1]] and a[diff[1]] == b[diff[0]])
    short, long_ = (a, b) if len(a) < len(b) else (b, a)
    i = 0
    while i < len(short) and short[i] == long_[i]:
        i += 1
    return short[i:] == long_[i + 1:]


def lookalike(ecosystem, name):
    popular = {normalize(ecosystem, p) for p in POPULAR[ecosystem]}
    if name in popular or len(name) < 4:
        return None
    return next((p for p in sorted(popular) if one_edit(name, p)), None)


@functools.lru_cache(maxsize=1024)
def registry_info(ecosystem, name):
    """'missing', the first publication date, or None when unknown. Cached: the same packages
    come back across the repositories of a CVE."""
    try:
        if ecosystem == "PyPI":
            status, body, cut, _ = http(f"https://pypi.org/pypi/{quote(name)}/json", limit=32 << 20)
        else:
            status, body, cut, _ = http(f"https://registry.npmjs.org/{quote(name, safe='@')}",
                                        limit=32 << 20)
    except NetError:
        return None
    if status == 404:
        return "missing"
    data = parse_json(body) if status == 200 and not cut else None
    try:
        if ecosystem == "PyPI":
            times = [parse_time(u.get("upload_time_iso_8601")) for files in
                     data.get("releases", {}).values() for u in files if isinstance(u, dict)]
            times = [t for t in times if t]
            return min(times) if times else None
        return parse_time(data.get("time", {}).get("created"))
    except (AttributeError, TypeError):
        return None


def check_deps(rep, deps, offline):
    unique = {}
    for d in deps:
        unique.setdefault((d["ecosystem"], normalize(d["ecosystem"], d["name"])), d)
    for (ecosystem, name), d in unique.items():
        near = lookalike(ecosystem, name)
        if near:
            rep.add("DP03", d["path"], d["line"], f"{d['name']} looks like {near}")
    if offline or not unique:
        return
    items = list(unique.values())[:MAX_DEPS]
    queries = [{"package": {"name": d["name"], "ecosystem": d["ecosystem"]}} for d in items]
    try:
        status, body, cut, _ = http("https://api.osv.dev/v1/querybatch", limit=32 << 20,
                                    data=json.dumps({"queries": queries}).encode(),
                                    headers={"Content-Type": "application/json"})
        data = parse_json(body) if status == 200 and not cut else None
        results = data.get("results") if isinstance(data, dict) else None
    except NetError:
        results = None
    if not isinstance(results, list):
        rep.warn("OSV could not be reached: packages were not checked against known malware")
    else:
        for d, result in zip(items, results):
            vulns = result.get("vulns", []) if isinstance(result, dict) else []
            malware = [str(v.get("id")) for v in vulns if isinstance(v, dict)
                       and str(v.get("id", "")).startswith("MAL-")]
            if malware:
                rep.add("DP01", d["path"], d["line"], f"{d['name']}: {', '.join(malware[:3])}")
    now = datetime.now(timezone.utc)
    lookups = [(d["ecosystem"], d["name"]) for d in items]
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for d, info in zip(items, pool.map(lambda key: registry_info(*key), lookups)):
            if info == "missing":
                rep.add("DP02", d["path"], d["line"], f"{d['name']} is not on {d['ecosystem']}")
            elif isinstance(info, datetime) and now - info < NEW:
                rep.add("DP04", d["path"], d["line"], f"{d['name']}: first published "
                                                      f"{info:%Y-%m-%d}")


def check_cves(rep, cves):
    """The CVE records: state, title, description and the links tagged as exploits."""
    out = []
    for cve in cves:
        try:
            status, body, cut, _ = http(f"https://cveawg.mitre.org/api/cve/{cve}", limit=8 << 20)
        except NetError as e:
            rep.warn(f"{cve} could not be checked: {e}")
            continue
        if status == 404:
            rep.add("GH04", "", 0, f"{cve} has no published record")
            out.append({"id": cve, "state": "NOT FOUND"})
            continue
        data = parse_json(body) if status == 200 and not cut else None
        try:
            out.append(cve_record(rep, cve, data))
        except (AttributeError, TypeError):
            rep.warn(f"{cve} could not be checked: HTTP {status}")
    return out


def cve_record(rep, cve, data):
    meta, containers = data.get("cveMetadata", {}), data.get("containers", {})
    cna, adp = containers.get("cna", {}), containers.get("adp") or []
    description = next((d.get("value", "") for d in cna.get("descriptions", [])
                        if isinstance(d, dict) and str(d.get("lang", "")).startswith("en")), "")
    if meta.get("state") == "REJECTED":
        rep.add("GH04", "", 0, f"{cve} was rejected")
    exploits = []
    for container in [cna, *adp]:
        refs = container.get("references") if isinstance(container, dict) else None
        for ref in refs if isinstance(refs, list) else []:
            tags = ref.get("tags") if isinstance(ref, dict) else None
            if isinstance(tags, list) and "exploit" in tags and LINK.fullmatch(str(ref.get("url"))):
                exploits.append(ref["url"])
    return {"id": cve, "state": str(meta.get("state", "")),
            "published": str(meta.get("datePublished", ""))[:10],
            "title": clean(cna.get("title") or description, 120),
            "description": str(description)[:3000], "exploits": exploits[:100]}


# --- local sources (host side) -------------------------------------------------------------


def read_regular(path, limit):
    """A regular file's first limit + 1 bytes, never following a link or opening a FIFO."""
    flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
             | getattr(os, "O_BINARY", 0))
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None, st.st_size
        chunks, size = [], 0
        while size <= limit and (chunk := os.read(fd, min(1 << 20, limit + 1 - size))):
            chunks.append(chunk)
            size += len(chunk)
        return b"".join(chunks), st.st_size
    finally:
        os.close(fd)


def read_dir(rep, root):
    """A directory's files, read without following links. Git's compressed objects are left
    out: past commits are not analyzed."""
    files, total = [], 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        rel = os.path.relpath(dirpath, root).replace(os.sep, "/")
        rel = "" if rel == "." else rel + "/"
        filenames = [n for n in filenames if not GIT_OBJECT.search((rel + n).lower())]
        links = [d for d in dirnames if os.path.islink(os.path.join(dirpath, d))]
        dirnames[:] = sorted(d for d in dirnames if d not in links)
        for name in sorted(filenames) + links:
            full, path = os.path.join(dirpath, name), rel + name
            if len(files) >= MAX_FILES or total >= MAX_TOTAL:
                rep.add("IN02", "", 0, f"stopped after {len(files):,} files: the rest was not "
                                       "analyzed")
                return files
            try:
                st = os.lstat(full)
                if stat.S_ISLNK(st.st_mode):
                    files.append(File(path, kind="link", target=os.readlink(full)))
                elif not stat.S_ISREG(st.st_mode):
                    files.append(File(path, kind="special"))
                else:
                    data, size = read_regular(full, MAX_FILE)
                    if data is None:
                        files.append(File(path, kind="special"))
                        continue
                    partial = len(data) > MAX_FILE
                    data = data[:MAX_PART] if partial else data
                    total += len(data)
                    files.append(File(path, data, size=size, partial=partial))
            except OSError as e:
                rep.add("IN02", path, 0, f"cannot read it: {e.strerror}")
    return files


def read_local(rep, target):
    st = os.lstat(target)
    name = os.path.basename(os.path.abspath(target))
    meta = {"source": "path", "repository": os.path.abspath(target), "name": name, "lines": []}
    if stat.S_ISLNK(st.st_mode):
        raise Fail(f"{target} is a symbolic link: give the path it points to")
    if stat.S_ISDIR(st.st_mode):
        files = read_dir(rep, target)
        return {**meta, "label": f"{target} (directory)"}, {
            "kind": "files", "name": name, "files": [f.to_json() for f in files]}
    if not stat.S_ISREG(st.st_mode):
        raise Fail(f"{target} is not a regular file or directory")
    data, size = read_regular(target, MAX_TOTAL)
    if data is None or len(data) > MAX_TOTAL:
        raise Fail(f"{target} is larger than {MAX_TOTAL >> 20} MB")
    if archive_type(data) in ("zip", "tar") and suffix(name) not in NOT_ARCHIVES:
        return {**meta, "label": f"{target} (archive)"}, {
            "kind": "archive", "name": name, "data": base64.b64encode(data).decode()}
    partial = len(data) > MAX_FILE
    single = File(name, data[:MAX_PART] if partial else data, size=size, partial=partial)
    return {**meta, "label": f"{target} (file)"}, {"kind": "files", "name": name,
                                                   "files": [single.to_json()]}


# --- targets (host side) -------------------------------------------------------------------

GITHUB_URL = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/"
                        r"([A-Za-z0-9._-]{1,100}?)(?:\.git)?"
                        r"(?:/(?:tree|commit)/([\w./-]{1,200}))?/?")
GITHUB_SHORT = re.compile(r"([A-Za-z0-9-]{1,39})/([A-Za-z0-9._-]{1,100})(?:@([\w./-]{1,200}))?")
GITHUB_BLOB = re.compile(r"(?:https?://)?(?:www\.)?github\.com/([A-Za-z0-9-]{1,39})/"
                         r"([A-Za-z0-9._-]{1,100})/blob/([\w.-]{1,100})/([^?#\s]{1,500})")
EDB_ID = re.compile(r"(?:EDB-|(?:https?://)?(?:www\.)?exploit-db\.com/(?:exploits|download|raw)/)"
                    r"(\d{1,7})/?", re.I)
PACKET_STORM = re.compile(r"https?://(?:www\.)?packetstorm(?:security\.com|\.news)/", re.I)
NOT_OWNERS = {"advisories", "apps", "collections", "enterprise", "features", "marketplace",
              "orgs", "search", "security", "settings", "sponsors", "topics", "users"}


def url_target(value):
    """The target that a URL, an EDB-ID or owner/repo names, or None."""
    if m := EDB_ID.fullmatch(value):
        return ("edb", m.group(1))
    if m := GITHUB_BLOB.fullmatch(value):
        path = posixpath.normpath(unquote(m.group(4)))
        return None if path.startswith(("..", "/")) else ("ghfile", *m.group(1, 2, 3), path)
    m = GITHUB_URL.fullmatch(value) or GITHUB_SHORT.fullmatch(value)
    if m and m.group(1).lower() not in NOT_OWNERS:
        return ("github", *m.group(1, 2, 3))
    return None


def link_target(url):
    """The target that a link from a CVE record points to, or None. A link into a GitHub
    repository stands for the repository."""
    url = url.split("#", 1)[0].split("?", 1)[0].rstrip("/")
    if not LINK.fullmatch(url):  # printable ASCII only: the link is shown as it is
        return None
    if PACKET_STORM.match(url):
        return ("packetstorm", url)
    target = url_target(url)
    return ("github", target[1], target[2], None) if target and target[0] in (
        "github", "ghfile") else target


def as_argument(target):
    """The poc_triage.py argument that analyzes target alone."""
    kind, *rest = target
    if kind == "ghfile":
        return "https://github.com/{}/{}/blob/{}/{}".format(*rest)
    if kind == "github":
        return f"{rest[0]}/{rest[1]}"
    return ("EDB-" if kind == "edb" else "") + rest[0]


def parse_target(value):
    if os.path.lexists(value):
        return ("path", value)
    if CVE_RE.fullmatch(value):
        return ("cve", value.upper())
    target = url_target(value)
    if not target:
        raise Fail(f"{value} is not a CVE ID, a GitHub repository (owner/repo) or URL, an EDB-ID "
                   "or an existing path")
    return target


def triage(args, prefix, target, cve_info=None, cache=None, collection=None):
    """Analyze one target: a repository, a file of one, an Exploit-DB entry or a local path.
    cache keeps lookups across the targets of a CVE."""
    rep, cache = Report(), {} if cache is None else cache
    if target[0] == "path":
        meta, bundle = read_local(rep, target[1])
    else:
        fetch = {"github": fetch_github, "ghfile": fetch_github_file,
                 "edb": fetch_edb}[target[0]]
        meta, files = fetch(rep, cache, collection, *target[1:])
        bundle = {"kind": "files", "name": meta["name"],
                  "code": meta.get("code", False), "files": [f.to_json() for f in files]}
    try:
        result = run_worker(bundle, prefix)
    except Hostile as e:  # a stalled or crashed analysis is a verdict, not a failure
        rep.add("IN05", "", 0, str(e))
        result = {"findings": [], "warnings": [], "deps": [], "cves": [],
                  "stats": {}, "paths": []}
    for finding in result["findings"]:
        rep.add(*finding)
    for warning in result["warnings"]:
        rep.warn(warning)
    if cve_info is None:
        cves = [args.cve.upper()] if args.cve else result["cves"]
        cve_info = [] if args.offline else check_cves(rep, cves)
    meta["cves"] = cve_info
    check_deps(rep, result["deps"], args.offline)
    return {"meta": meta, "rep": rep, "stats": result["stats"], "paths": result["paths"]}


# --- a CVE: every PoC (host side) ----------------------------------------------------------

FOUND_BY = ("Metasploit", "Exploit-DB", "Nuclei", "GitHub search", "PoC-in-GitHub", "CVE record")
CURATED_SOURCES = ("Metasploit", "Exploit-DB", "Nuclei")  # analyzed first, beyond --max-repos
SOURCE_OF = {"github": "GitHub", "edb": "Exploit-DB"}
MODULE = re.compile(r"modules(?:/[\w-][\w.-]*)+\.(?:rb|py|go)")
TEMPLATE = re.compile(r"[\w-]+(?:/[\w-][\w.-]*)+\.ya?ml")


def label(entry):
    return entry["name"] if entry["source"] == "GitHub" else f"{entry['source']} {entry['name']}"


def github_index(full, ref, path):
    """A file of a GitHub repository that lists PoCs: (commit, bytes)."""
    sha = github_commit(full, ref)[0]
    return sha, get(f"https://raw.githubusercontent.com/{full}/{sha}/{path}") or b""


def find_pocs(rep, cve, cve_info, cache):
    """Every PoC found for the CVE: the Metasploit modules, Exploit-DB entries and Nuclei
    templates that list it, the GitHub repositories that name it, and the PoCs that its record
    links to. Curated files come first, then repositories named after the CVE, the most-starred
    first."""
    _, year, number = cve.split("-")
    names_it = re.compile(rf"cve[\W_]*{year}[\W_]*{number}(?!\d)", re.I)
    found = {}

    def add(target, source, by, name, stars=None, created="", **extra):
        entry = found.setdefault(repr([str(t).lower() for t in target]), {
            "target": target, "source": source, "name": name, "found_by": [], "stars": stars,
            "named": bool(names_it.search(name)), "created": created, **extra})
        if by not in entry["found_by"]:
            entry["found_by"].append(by)

    def repository(item, by):  # from a search or a list, if it names the CVE
        if not isinstance(item, dict):
            return
        full = str(item.get("full_name"))
        topics = item.get("topics") if isinstance(item.get("topics"), list) else []
        text = " ".join([full, str(item.get("description") or ""), *map(str, topics)])
        if not (REPO_NAME.fullmatch(full) and names_it.search(text)):
            return
        stars = item.get("stargazers_count")
        add(("github", *full.split("/"), None), "GitHub", by, full,
            stars if isinstance(stars, int) else 0, str(item.get("created_at") or "")[:20])

    def link(url, by):
        target = link_target(url)
        if target and target[0] == "packetstorm":
            add(target, "Packet Storm", by, url.split("://", 1)[1][:120], status="not analyzed",
                reason="its terms must be accepted in a browser")
        elif target:
            name = f"{target[1]}/{target[2]}" if target[0] == "github" else target[1]
            add(target, SOURCE_OF[target[0]], by, name)

    def metasploit():
        sha, body = github_index(MSF, "master", "db/modules_metadata_base.json")
        modules = parse_json(body)
        for m in modules.values() if isinstance(modules, dict) else []:
            refs = m.get("references") if isinstance(m, dict) else None
            path = str(m.get("path")).lstrip("/") if isinstance(refs, list) else ""
            if path and cve in refs and MODULE.fullmatch(path):
                add(("ghfile", *MSF.split("/"), sha, path), "Metasploit", "Metasploit",
                    clean(m.get("fullname") or path, 120))

    def exploit_db():
        for number_, row in edb_index(cache)[1].items():
            if cve in row.get("codes", "").split(";"):
                add(("edb", number_), "Exploit-DB", "Exploit-DB", number_,
                    created=row.get("date_published", "")[:10],
                    note="verified by Exploit-DB" if row.get("verified") == "1" else None)

    def nuclei():
        sha, body = github_index(NUCLEI, "main", "cves.json")
        for line in body.split(b"\n"):
            item = parse_json(line) if cve.encode() in line else None
            if (isinstance(item, dict) and item.get("ID") == cve
                    and TEMPLATE.fullmatch(str(item.get("file_path")))):
                add(("ghfile", *NUCLEI.split("/"), sha, item["file_path"]), "Nuclei", "Nuclei",
                    item["file_path"], note="a detector, not an exploit")

    def github_search():
        query = quote(f'"{cve}" in:name,description,topics')
        data = github_api(f"/search/repositories?q={query}&sort=stars&order=desc&per_page=100")
        items = data.get("items") if isinstance(data, dict) else None
        for item in items if isinstance(items, list) else []:
            repository(item, "GitHub search")

    def poc_in_github():
        items = parse_json(get("https://raw.githubusercontent.com/nomi-sec/PoC-in-GitHub/"
                               f"master/{year}/{cve}.json") or b"[]")
        for item in items if isinstance(items, list) else []:
            repository(item, "PoC-in-GitHub")

    for name, function in (("Metasploit", metasploit), ("Exploit-DB", exploit_db),
                           ("Nuclei", nuclei), ("GitHub search", github_search),
                           ("PoC-in-GitHub", poc_in_github)):
        try:
            function()
        except (Fail, NetError) as e:
            rep.warn(f"{name} could not be read: {e}")
    for c in cve_info:
        for url in c.get("exploits", []):
            link(url, "CVE record")
    order = {source: i for i, source in enumerate(CURATED_SOURCES)}
    return sorted(found.values(), key=lambda e: (
        "status" in e, order.get(e["source"], len(order)), not e["named"], -(e["stars"] or 0),
        e["created"] or "9999"))


def code_files(meta):
    """What a repository is made of, documentation and media aside: {path: (sha, size)}."""
    out = {}
    for path, blob in meta.get("blobs", {}).items():
        name = path.lower().rsplit("/", 1)[-1]
        if not (name.startswith(("readme", "license", "licence", "copying", "changelog"))
                or name in (".gitignore", ".gitattributes")
                or suffix(name) in DOC_EXT or suffix(name) in MEDIA_EXT):
            out[path] = blob
    return out


def relate(results):
    """Find copies among the analyzed PoCs, whatever their source: a newer one that holds most
    of the code of an older one. A copy that adds or changes files gets GH06; an identical one
    is noted. Returns notes on files with high findings that appear in several PoCs."""
    done = sorted((r for r in results if r["status"] == "analyzed"),
                  key=lambda r: r["created"] or "9999")
    files = [code_files(r["meta"]) for r in done]
    for i, newer in enumerate(done):
        mine = files[i]
        shas = {sha for sha, _ in mine.values()}
        best, shared = None, 0
        for j in range(i):
            theirs = {sha for path, (sha, size) in files[j].items()
                      if size >= 200 and suffix(path) in CODE_EXT}
            common = len(theirs & shas)
            if theirs and common >= (len(theirs) + 1) // 2 and common > shared:
                best, shared = j, common
        if best is None:
            continue
        original = files[best]
        known = {sha for sha, _ in original.values()}
        added = [p for p, (sha, _) in mine.items() if sha not in known and p not in original]
        changed = [p for p, (sha, _) in mine.items() if sha not in known and p in original]
        if added or changed:
            parts = [f"copies {label(done[best])}"]
            parts += [f"adds {', '.join(added[:5])}"] if added else []
            parts += [f"changes {', '.join(changed[:5])}"] if changed else []
            newer["rep"].add("GH06", "", 0, ", ".join(parts))
        else:
            newer["copy_of"] = label(done[best])
    holders = {}
    for r in done:
        blobs = r["meta"].get("blobs", {})
        for f in r["rep"].findings:
            if RULES[f["rule"]][0] == "high" and f["path"] in blobs:
                holders.setdefault(blobs[f["path"]][0], {})[label(r)] = f["path"]
    return [f"the same file with high findings is in {len(h)} PoCs: "
            + ", ".join(f"{name} ({path})" for name, path in sorted(h.items()))
            for h in holders.values() if len(h) > 1]


def run_cve(args, prefix, cve):
    """Find the PoCs for a CVE, then analyze each one like a single target: the curated files
    all, and the first --max-repos repositories."""
    header, cache = Report(), {}
    cve_info = check_cves(header, [cve])
    results = find_pocs(header, cve, cve_info, cache)
    if "api.github.com" not in TOKENS and len(results) > 2:
        header.warn("without GITHUB_TOKEN, GitHub allows 60 requests an hour, enough for about "
                    "10 repositories")
    todo, others, limited = [], 0, False
    for entry in results:
        if "status" in entry:
            continue
        others += entry["source"] not in CURATED_SOURCES
        if others > args.max_repos and entry["source"] not in CURATED_SOURCES:
            entry.update(status="not analyzed", reason=f"beyond --max-repos {args.max_repos}")
        else:
            todo.append(entry)
    for i, entry in enumerate(todo, 1):
        if limited and entry["target"][0] in ("github", "ghfile"):
            entry.update(status="not analyzed", reason="GitHub rate limit reached")
            continue
        if sys.stderr.isatty():
            print(f"[{i}/{len(todo)}] {label(entry)}", file=sys.stderr)
        try:
            entry.update(triage(args, prefix, entry["target"], cve_info, cache, COLLECTION),
                         status="analyzed")
        except RateLimit:
            limited = True
            entry.update(status="not analyzed", reason="GitHub rate limit reached")
        except Skip as e:
            entry.update(status="skipped", reason=str(e))
        except Fail as e:
            entry.update(status="failed", reason=str(e))
    return {"cve": cve, "info": cve_info, "results": results, "notes": relate(results),
            "warnings": header.warnings}


# --- output --------------------------------------------------------------------------------


def verdict(counts):
    if counts["high"]:
        return "do not run it"
    if counts["medium"]:
        return "read the findings before you run it"
    return "no known indicators"


def claim(c):
    if c.get("state") == "PUBLISHED":
        return f"{c['id']}: published {c.get('published')}: {c.get('title', '')}"
    return f"{c['id']}: {c.get('state', '').lower()}"


def findings_json(rep):
    return [{**f, "severity": RULES[f["rule"]][0], "title": RULES[f["rule"]][1]}
            for f in rep.sorted()]


def render_text(out, meta, rep, stats, sandbox, min_severity):
    w = out.write
    w(f"poc-triage {VERSION}: {clean(meta['label'], 300)}\n")
    rows = list(meta.get("lines", []))
    rows += [("claims", claim(c)) for c in meta.get("cves", [])]
    partial = stats.get("partial", 0)
    if stats:  # none when the analysis was stopped (IN05)
        rows.append(("files", f"{stats.get('files', 0)} read: {stats.get('text', 0)} text, "
                              f"{stats.get('binary', 0)} binary" + (f", {partial} only in part"
                                                                     if partial else "")))
    rows.append(("sandbox", sandbox))
    for key, value in rows:
        if value:
            w(f"  {key:<11} {clean(value, 160)}\n")
    w("\n")
    current = None
    for f in rep.sorted():
        severity, title, why = RULES[f["rule"]]
        if RANK[severity] > RANK[min_severity]:
            continue
        if f["rule"] != current:
            if current:
                w("\n")
            current = f["rule"]
            w(f"{severity.upper():<7} {f['rule']}  {title}\n{'':14}{why}\n")
        where = f["path"] + (f":{f['line']}" if f["line"] else "")
        w(f"{'':14}{'  '.join(p for p in (where, f['detail']) if p)}\n")
    if current:
        w("\n")
    for warning in rep.warnings:
        w(f"warning: {warning}\n")
    counts = rep.counts()
    w(f"Verdict: {verdict(counts)} ({', '.join(f'{n} {s}' for s, n in counts.items())})\n")
    w("Nothing was run or written. No finding does not mean safe: run PoCs in a disposable VM.")
    if meta.get("commit"):
        w(f"\nThis verdict covers commit {meta['commit'][:12]} only.")
    w("\n")


def render_json(out, meta, rep, stats, sandbox, paths):
    counts = rep.counts()
    json.dump({"tool": "poc-triage", "version": VERSION,
               "target": {k: meta.get(k) for k in ("source", "repository", "commit", "ref")},
               "cves": [{k: v for k, v in c.items() if k != "description"}
                        for c in meta.get("cves", [])],
               "sandbox": sandbox, "verdict": verdict(counts), "counts": counts,
               "findings": findings_json(rep), "warnings": rep.warnings,
               "stats": stats, "files": paths}, out, indent=2, ensure_ascii=True)
    out.write("\n")


SHORT_VERDICT = {"do not run it": "do not run", "read the findings before you run it":
                 "read findings", "no known indicators": "no indicators"}


def render_cve_text(out, batch, sandbox, min_severity):
    """A table of every PoC found for the CVE, then what each analyzed one holds."""
    w, results = out.write, batch["results"]
    done = [r for r in results if r["status"] == "analyzed"]
    w(f"poc-triage {VERSION}: {batch['cve']}\n")
    found = ", ".join(f"{by} {n}" for by in FOUND_BY
                      if (n := sum(by in r["found_by"] for r in results)))
    rows = [("claims", claim(c)) for c in batch["info"]] + [
        ("found", f"{len(results)} PoCs" + (f": {found}" if found else "")),
        ("analyzed", f"{len(done)}: Metasploit, Exploit-DB and Nuclei first, then repositories "
                     "named after the CVE, the most-starred first"),
        ("sandbox", sandbox)]
    for key, value in rows:
        w(f"  {key:<11} {clean(value, 160)}\n")
    w("\n")
    if not results:
        w("No PoC found for this CVE.\n")
    else:
        w(f"{'VERDICT':<14} {'HIGH':>4} {'MED':>4}  {'CREATED':<10} {'STARS':>6}  "
          f"{'SOURCE':<10}  NAME\n")
    pending = {}
    for r in results:
        if r["status"] == "not analyzed":
            pending.setdefault(r["reason"], []).append(clean(label(r), 120))
            continue
        if r["status"] == "analyzed":
            counts = r["rep"].counts()
            status, high, medium = SHORT_VERDICT[verdict(counts)], counts["high"], counts["medium"]
            notes = [n for n in (r.get("note"), r.get("copy_of") and f"copy of {r['copy_of']}")
                     if n]
            note = f" ({'; '.join(notes)})" if notes else ""
        else:
            status, high, medium, note = r["status"], "", "", f": {clean(r['reason'], 100)}"
        stars = "" if r["stars"] is None else r["stars"]
        w(f"{status:<14} {high!s:>4} {medium!s:>4}  {clean(r['created'][:10]):<10} "
          f"{stars!s:>6}  {r['source']:<10}  {clean(r['name'] + note, 300)}\n")
    for reason, names in pending.items():
        rest = f" and {len(names) - 5} more" if len(names) > 5 else ""
        w(f"not analyzed ({reason}): {', '.join(names[:5])}{rest}\n")
    for r in done:
        shown = [f for f in r["rep"].sorted() if RANK[RULES[f["rule"]][0]] <= RANK[min_severity]]
        if not (shown or r["rep"].warnings):
            continue
        w(f"\n{clean(label(r), 200)} at {r['meta']['commit'][:12]}\n")
        for rule in dict.fromkeys(f["rule"] for f in shown):
            hits = [f for f in shown if f["rule"] == rule]
            first = hits[0]
            where = (first["path"] + (f":{first['line']}" if first["line"] else "")
                     if first["path"] else first["detail"])
            more = f" (and {len(hits) - 1} more)" if len(hits) > 1 else ""
            w(f"  {RULES[rule][0].upper():<7} {rule}  {RULES[rule][1]}: {clean(where, 140)}"
              f"{more}\n")
        for warning in r["rep"].warnings:
            w(f"  warning: {warning}\n")
    if batch["notes"]:
        w("\nCampaigns\n")
        for note in batch["notes"]:
            w(f"  {clean(note, 300)}\n")
    w("\n")
    for warning in batch["warnings"]:
        w(f"warning: {warning}\n")
    w("For the full report on one of them: poc_triage.py TARGET, with the target from --json\n"
      "Nothing was run or written. No finding does not mean safe: run PoCs in a disposable VM.\n"
      "Each verdict covers the commit shown only.\n")


def render_cve_json(out, batch, sandbox):
    results = []
    for r in batch["results"]:
        item = {"source": r["source"], "name": r["name"], "target": as_argument(r["target"]),
                **{k: r.get(k) for k in ("found_by", "stars", "created", "note", "status",
                                         "reason", "copy_of")}}
        if r["status"] == "analyzed":
            counts = r["rep"].counts()
            item.update(commit=r["meta"]["commit"], verdict=verdict(counts), counts=counts,
                        findings=findings_json(r["rep"]), warnings=r["rep"].warnings,
                        stats=r["stats"])
        results.append(item)
    json.dump({"tool": "poc-triage", "version": VERSION, "cve": batch["cve"],
               "cves": [{k: v for k, v in c.items() if k != "description"}
                        for c in batch["info"]],
               "sandbox": sandbox, "results": results, "campaigns": batch["notes"],
               "warnings": batch["warnings"]}, out, indent=2, ensure_ascii=True)
    out.write("\n")


# --- main ----------------------------------------------------------------------------------

NO_SANDBOX = ("no sandbox available: install bubblewrap (apt install bubblewrap, dnf install "
              "bubblewrap), or run poc-triage inside a disposable VM or container and pass "
              "--no-sandbox")


def run(args, out):
    target = parse_target(args.target)
    if args.offline and target[0] != "path":
        raise Fail("--offline works only on a local path")
    if args.cve and (target[0] == "cve" or not CVE_RE.fullmatch(args.cve)):
        raise Fail("--cve takes a CVE ID, for one repository or path")
    if args.max_repos < 1:
        raise Fail("--max-repos must be 1 or more")
    prefix = None if args.no_sandbox else sandbox_prefix()
    if prefix is None and not args.no_sandbox:
        raise Fail(NO_SANDBOX)
    set_tokens(os.environ)
    sandbox = sandbox_label(prefix)
    if target[0] == "cve":
        batch = run_cve(args, prefix, target[1])
        if args.json:
            render_cve_json(out, batch, sandbox)
        else:
            render_cve_text(out, batch, sandbox, args.min_severity)
        reports = [r["rep"] for r in batch["results"] if r["status"] == "analyzed"]
    else:
        r = triage(args, prefix, target)
        if args.json:
            render_json(out, r["meta"], r["rep"], r["stats"], sandbox, r["paths"])
        else:
            render_text(out, r["meta"], r["rep"], r["stats"], sandbox, args.min_severity)
        reports = [r["rep"]]
    if args.fail_on and any(RANK[RULES[f["rule"]][0]] <= RANK[args.fail_on]
                            for rep in reports for f in rep.findings):
        return 1
    return 0


def main(argv=None, out=None):
    parser = argparse.ArgumentParser(
        prog="poc_triage.py", description="Check a proof-of-concept exploit before you run it.")
    parser.add_argument("target", nargs="?",
                        help="owner/repo[@ref], a GitHub URL, an EDB-ID, a local directory, file "
                             "or archive, or a CVE ID to analyze every PoC found for it")
    parser.add_argument("--cve", help="the CVE the PoC claims, when its name does not say")
    parser.add_argument("--max-repos", type=int, default=MAX_REPOS, metavar="N",
                        help=f"for a CVE ID, analyze at most N repositories (default "
                             f"{MAX_REPOS}); Metasploit, Exploit-DB and Nuclei files are always "
                             "analyzed")
    parser.add_argument("--json", action="store_true", help="JSON output")
    parser.add_argument("--offline", action="store_true",
                        help="no network: local paths only, no package or CVE lookups")
    parser.add_argument("--no-sandbox", action="store_true",
                        help="analyze without bubblewrap, only inside a disposable VM or "
                             "container")
    parser.add_argument("--min-severity", choices=SEVERITIES, default="info",
                        help="hide findings below this severity")
    parser.add_argument("--fail-on", choices=SEVERITIES,
                        help="exit 1 when a finding has this severity or higher")
    parser.add_argument("--worker", action="store_true", help=argparse.SUPPRESS)
    args = parser.parse_args(argv)
    if args.worker:
        return worker()
    if not args.target:
        parser.error("give a target: owner/repo, a URL, an EDB-ID, a path or a CVE ID")
    try:
        return run(args, out or sys.stdout)
    except Fail as e:
        print(f"poc-triage: {clean(e, 400)}", file=sys.stderr)
        return 2
    except KeyboardInterrupt:
        return 130
    except Exception as e:  # noqa: BLE001 - an unexpected error is a failure, never a verdict
        print(f"poc-triage: {type(e).__name__}: {clean(e, 400)}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
