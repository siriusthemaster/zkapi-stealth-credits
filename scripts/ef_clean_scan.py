#!/usr/bin/env python3
"""EF-clean scan. Fails (exit 1) when repository content, a file path or a commit message
contains one of the banned terms of task A-717 (four words matched in any case, one two-letter
uppercase word matched standalone), an em dash or an en dash. The terms are stored hex encoded so
that this file passes its own scan. Scans every tracked or untracked non-ignored file and every
commit message on the current branch.

Author: Sirius (@siriusthemaster)
"""
import re
import subprocess
import sys

# Hex encoded: four case-insensitive substrings, then one case-sensitive standalone word.
_SUBSTRINGS = ["746f6b656e", "24657068", "657068656d6572616c", "6570682e6d6f6e6579"]
_WORD = "4341"


def _d(h):
    return bytes.fromhex(h).decode()


RULES = [(_d(h), re.compile(re.escape(_d(h)), re.I)) for h in _SUBSTRINGS]
RULES.append((_d(_WORD), re.compile(r"(?<![A-Za-z0-9_])" + _d(_WORD) + r"(?![A-Za-z0-9_])")))
RULES.append(("em dash", re.compile("\u2014")))
RULES.append(("en dash", re.compile("\u2013")))


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True).stdout


def main():
    files = [f for f in git("ls-files", "-z", "--cached", "--others", "--exclude-standard").decode().split("\0") if f]
    hits = []
    for path in files:
        for label, rx in RULES:
            if rx.search(path):
                hits.append(f"{path}: path contains {label}")
        try:
            text = open(path, "rb").read().decode("utf-8", errors="replace")
        except (FileNotFoundError, IsADirectoryError):
            continue
        for n, line in enumerate(text.splitlines(), 1):
            for label, rx in RULES:
                if rx.search(line):
                    hits.append(f"{path}:{n}: {label}")
    try:
        log = git("log", "--format=%H%n%an <%ae>%n%cn <%ce>%n%B%x00").decode()
    except subprocess.CalledProcessError:
        log = ""
    for entry in filter(None, (e.strip() for e in log.split("\0"))):
        sha = entry.split("\n", 1)[0][:12]
        for label, rx in RULES:
            if rx.search(entry):
                hits.append(f"commit {sha}: {label}")
    for h in hits:
        print(h)
    print(f"ef-clean scan: {len(files)} files, {len(hits)} hits")
    return 1 if hits else 0


if __name__ == "__main__":
    sys.exit(main())
