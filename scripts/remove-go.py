#!/usr/bin/env python3
"""The last step of the move to Rust: removes the Go gateway from the checkout.

    scripts/remove-go.py            say what would be done
    scripts/remove-go.py --apply    do it (needs a clean work tree)

Run it when everything Go did is merged into rust/. It commits nothing: look at
`git diff --cached` first. It stops before it changes anything if
the Rust tests still read files of internal/ or cmd/ that it does not know. What
it cannot decide it lists at the end. It removes itself as well.

What it does:
  1. moves the detection table that the Rust tests read from
     internal/dlp/testdata/detection to rust/testdata/detection, unless it is
     there already;
  2. deletes cmd/, internal/, go.mod, go.sum and leftovers (rust/redis.pid);
     analyzer/ stays: it is a module of its own;
  3. takes the Go job out of .github/workflows/ci.yml and the names of the Go
     binaries out of .gitignore;
  4. drops references to files of the Go version from comments (PHRASES);
  5. checks: no path into cmd/ or internal/ is left, links in the documents
     work.
"""

import os
import re
import subprocess
import sys
import textwrap

DELETE = ["cmd", "internal", "go.mod", "go.sum", "rust/redis.pid", "scripts/remove-go.py"]
OLD_TABLE = "internal/dlp/testdata/detection"
NEW_TABLE = "rust/testdata/detection"

# (file, text, what replaces it). A space also stands for a line break of a
# comment. A text that is not there (any more) is skipped.
PHRASES = [
    ("rust/src/dmarc.rs", "Port of the Go `internal/dmarc`: fetches", "Fetches"),
    ("rust/src/spf.rs", "resolver. Port of the Go `internal/spfutil` wrapper plus a native `check_host()` implementation",
     "resolver: a native `check_host()`\n//! implementation"),
    ("rust/src/mimeproc.rs", "Port of the Go `internal/mimeproc` parsing/extraction surface used by the DLP scanner.",
     "What the DLP scanner reads\n//! a message with."),
    ("rust/src/mimeproc.rs", "Port of the Go `SanitizeFilename` (with the trailing-dot normalization).",
     "A safe name for a file (with the trailing-dot normalization)."),
    ("rust/src/dkim.rs", "Port of the Go `internal/dkimutil`: verifies", "Verifies"),
    ("rust/src/greylist.rs", " Port of the Go `internal/greylist` package.", ""),
    ("rust/src/model.rs", " Port of the Go `internal/model`.", ""),
    ("rust/src/gateway.rs", "proxy. Port of the Go `internal/gateway` server: a before- queue", "proxy: a before-\n//! queue"),
    ("rust/src/dnsbl.rs", " Port of the Go `internal/dnsbl` package.", ""),
    ("rust/src/outbound.rs", "Prevention. Port of the Go `internal/outbound` decision core: scan", "Prevention: scan"),
    ("rust/src/outbound.rs", 'concat!( env!("CARGO_MANIFEST_DIR"), "/../internal/dlp/testdata/detection/" );',
     'concat!(env!("CARGO_MANIFEST_DIR"), "/testdata/detection/");'),
    ("rust/src/outbound.rs", "internal/dlp/testdata/detection/cases.json, the table the Go and Rust scanners are both tested with (see the README there).",
     "testdata/detection/cases.json (see the README there)."),
    ("rust/src/outbound.rs", "testdata/detection/cases.json, the table the Go and Rust scanners are both tested with (see the README there).",
     "testdata/detection/cases.json (see the README there)."),
    ("rust/src/queue.rs", "engine. Port of the Go `internal/queue`. The in-memory queue (dev/ tests) and the verdict retry/dead-letter logic are ported here; the Redis transport lands with the Redis wiring.",
     "engine. The in-memory queue (dev/\n//! tests) and the verdict retry/dead-letter logic are here, the Redis transport is\n//! in [`crate::redisq`]."),
    ("rust/src/internalapi.rs", " Port of the Go `internal/internalapi`.", "\n//!"),
    ("rust/src/internalapi.rs", "Tokens are those of the Go build (encodeCursor in dlp.go).", "Tokens are those of the Go version."),
    ("rust/src/smtpclient.rs", "server. Port of the Go `internal/smtpclient` (plaintext", "server (plaintext"),
    ("rust/src/ratelimit.rs", " Port of the Go `internal/ratelimit` package.", ""),
    ("rust/src/storage/encrypt.rs", "Objects written by the Go implementation (fixtures generated with internal/storage/encrypt.go: v1",
     "Objects written by the Go version (v1"),
    ("rust/src/storage/mod.rs", "messages. Port of the Go `internal/storage`: an async", "messages: an async"),
    ("rust/src/storage/s3.rs", "storage: the S3 backend of the Go `internal/storage` on a small", "storage on a small"),
    ("rust/src/storage/fs.rs", "store. Port of the Go `storage.FS`: atomic", "store: atomic"),
    ("rust/src/processor.rs", "proxy. Port of the Go `internal/gateway` Processor:", "proxy:"),
    ("rust/src/mimetree.rs", "rewriting. Port of the Go `internal/mimeproc` Part tree, `Extract` and `InsertBanner`: the message", "rewriting: the message"),
    ("rust/src/store/postgres.rs", " Port of the Go `internal/store` Postgres (`postgres.go`, `postgres_dlp.go`).", ""),
    ("rust/src/store/mod.rs", "gateway. Port of the Go `internal/store`. `Store` is the async trait implemented by the in-memory store (here) and, later, the Postgres store.",
     "gateway: `Store` is the async trait that\n//! the in-memory and the Postgres store implement."),
    ("rust/src/store/memory.rs", " Port of the Go `internal/store` Memory.", ""),
    ("rust/src/redisq.rs", " (port of the Go `internal/queue` Redis).", "."),
    ("rust/src/config.rs", " Port of the Go `internal/config` (full feature set).", ""),
    ("rust/src/webhook.rs", " Port of the Go `internal/webhook`.", ""),
    ("rust/src/arc/canon.rs", " Port of the Go `internal/arc` canon.", ""),
    ("rust/src/arc/seal.rs", "sealing. Port of the Go `internal/arc` sealer: builds", "sealing: builds"),
    ("rust/src/authres.rs", " Port of the Go `internal/authres`.", ""),
    ("rust/src/notify.rs", " Port of the Go `internal/outbound/notices.go` and `internal/digest`.", ""),
    ("rust/src/notify.rs", " (port of Go `internal/digest`)", ""),
    ("rust/src/paramread.rs", " The same as the Go `internal/mimeproc/paramread.go`.", ""),
    ("rust/src/metrics.rs", " Port of the Go `internal/metrics` (same metric names and labels).", ""),
    ("rust/src/portal/tests.rs", " Ports of the Go `internal/portal/*_test.go` that apply to the Rust download flow.", ""),
    ("rust/src/portal/limiter.rs", "portal. Port of the Go `portal/ratelimit.go` `ipLimiter`, built", "portal, built"),
    ("rust/src/portal/dlp.rs", " Port of the Go `portal/dlp.go`.", ""),
    ("rust/src/portal/auth.rs", " Port of the Go `portal/auth.go`.", ""),
    ("rust/src/portal/codes.rs", " Port of the code stores of the Go `portal/auth.go`.", ""),
    ("rust/src/portal/mod.rs", " Port of the Go `internal/portal`.", ""),
    ("rust/src/portal/tickets.rs", " Port of the Go `portal/tickets.go`.", ""),
    ("rust/src/portal/admin.rs", " Port of the Go `portal/dlp_admin.go`.", ""),
    ("rust/src/service.rs", "service. Port of the Go `internal/service` Quarantine: it", "service: it"),
    ("rust/src/janitor.rs", "together. Port of the Go `Service.ResultHandler`/`ApplyVerdict`, `Service.Janitor`/`SweepOnce`, the outbound hold janitor, `notify.SMTPSender`, and the release path of the DLP review",
     "together: verdicts\n//! are applied, stalled analyses and expired files and holds dealt with, notices\n//! sent, and held mail released after the DLP review"),
    ("rust/src/lib.rs", " (Rust port of the Go implementation). This crate is a work-in-progress port of the Go `secmail` gateway. Modules are ported subsystem by subsystem; the pure-logic layers land first and the async I/O layers (SMTP proxy, HTTP portal, Postgres/Redis stores) follow.",
     ". See the README."),
    ("rust/tests/mail_path.rs", " Port of the Go `internal/gateway/lineending_test.go`.", ""),
    ("rust/tests/cost.rs", " The same as the Go internal/mimeproc/cost_test.go.", ""),
    ("rust/tests/dlp_cost.rs", " The same as the Go internal/dlp/hostile_test.go (which also covers PDF, 7z, OLE, images, ...).", ""),
    # DLP, also as its last part words it.
    ("rust/src/dlp/mod.rs", " Port of the Go `internal/dlp` text-detection core.", ""),
    ("rust/src/dlp/mod.rs", " Port of the Go `internal/dlp`.", ""),
    ("rust/src/dlp/detectors.rs", " Port of the Go `internal/dlp/detectors.go`.", ""),
    ("rust/src/dlp/context.rs", " The Go `internal/dlp/context.go` holds the same rules; both are tested with `internal/dlp/testdata/detection/cases.json`.",
     " Tested with\n//! `testdata/detection/cases.json`."),
    ("rust/src/dlp/memory.rs", " The same as the Go internal/dlp/membudget.go.", ""),
    ("rust/src/dlp/columns.rs", " The Go `internal/dlp/columns.go` is the same.", ""),
    ("rust/src/dlp/extract.rs", "Port of the ZIP/OOXML path of the Go `internal/dlp/extract.go` with the same kind of bounds:", "The bounds:"),
    ("rust/src/dlp/scan.rs", "Port of the Go `internal/dlp/scan.go` (text-scanning core; the MIME/OCR extraction side lands with the mimeproc port).", ""),
    ("rust/src/dlp/child.rs", " The same as the Go internal/dlp/child.go.", ""),
    ("rust/src/dlp/sevenzip.rs", " The same as the Go internal/dlp/archive.go.", ""),
    ("rust/src/dlp/ocr.rs", " The same as the Go internal/dlp/ocr.go and the picture part of scan.go.", ""),
    ("rust/src/dlp/convert.rs", " The same as the Go internal/dlp/convert.go.", ""),
    ("rust/src/dlp/tempdir.rs", " The same as the Go internal/dlp/tempdir.go, whose leftovers are recognized too.", " Leftovers of the Go\n//! version are recognized too."),
    ("rust/src/dlp/picture/scale.rs", "The Go Authors; internal/dlp/preprocess.go):", "The Go Authors):"),
    ("rust/src/dlp/pdf/text.rs", " The same as the Go internal/dlp/pdftext.go.", ""),
    ("rust/src/dlp/pdf/image.rs", " The same as the Go internal/dlp/pdfimg.go.", ""),
    (NEW_TABLE + "/README.md", "`cases.json` is run by both scanners with the default thresholds and actions: `TestDetectionTable` (internal/outbound/detection_test.go) and `detection_table` (rust/src/outbound.rs).",
     "`cases.json` is run with the default thresholds and actions by\n`detection_table` (rust/src/outbound.rs)."),
    (NEW_TABLE + "/README.md", "Both scanners put each of them, and every reference word, before each case that finds something: none may find less (`TestReferenceWordsHideNothing`, internal/dlp/trigger_test.go; `reference_words_hide_nothing`, rust/src/outbound.rs).",
     "A test\nputs each of them, and every reference word, before each case that finds\nsomething: none may find less (`reference_words_hide_nothing`,\nrust/src/outbound.rs)."),
]

GO_PATH = re.compile(
    r"(?<![\w./-])(?:\.\./)*(?:internal/(?!v1\b)[a-z]|cmd/[a-z])|\b(?!main\b)\w+\.go\b|(?<!analyzer/)\bgo\.(?:mod|sum)\b"
)
# (Files that talk of analyzer/, or are data.)
NOT_GO = re.compile(r"^(analyzer/|rust/Cargo.lock|rust/fuzz/Cargo.lock|rust/testdata/(mime|from_go|config|pgdsn|dlp)/|\.git/)")
# "internal/admin API", a URL, the worker's go.mod in its CI job.
KNOWN = re.compile(r"internal/admin API|siem\.internal/|analyzer/go\.mod|go\.mod is well-formed|regexp/syntax/parse\.go")


def git(*args):
    return subprocess.run(["git", *args], check=True, capture_output=True, text=True).stdout


def tracked():
    return [f for f in git("ls-files").splitlines() if os.path.isfile(f)]


def read(path):
    with open(path, encoding="utf-8", newline="") as f:
        return f.read()


def write(path, text):
    with open(path, "w", encoding="utf-8", newline="") as f:
        f.write(text)


def flexible(text):
    """The text, wrapped in a comment in any way (blank comment lines count)."""
    words = [re.escape(w) for w in text.split(" ")]
    return re.compile(r"(?:\s+(?://[/!]\s*)*)".join(words))


def rewrap(text, at):
    """Fills the lines of the comment paragraph around offset `at` anew."""
    lines = text.split("\n")
    here = text.count("\n", 0, at)

    def words(i):
        m = re.match(r"( *//[/!]) (?! |[-*|#`0-9])(.*)", lines[i]) if 0 <= i < len(lines) else None
        return m and (m[1], m[2])

    if not words(here):
        return text
    first = last = here
    while words(first - 1):
        first -= 1
    while words(last + 1):
        last += 1
    prefix = words(here)[0]
    joined = " ".join(words(i)[1] for i in range(first, last + 1))
    out = textwrap.wrap(
        re.sub(r"(?<=\w[-/]) (?=\w)", "", joined), 80,
        initial_indent=prefix + " ", subsequent_indent=prefix + " ",
        break_long_words=False, break_on_hyphens=False)
    return "\n".join(lines[:first] + out + lines[last + 1:])


def phrases(apply):
    done = 0
    for path, text, new in PHRASES:
        if not os.path.isfile(path):
            continue
        s = read(path)
        m = flexible(text).search(s)
        if not m:
            continue
        done += 1
        out = s[: m.start()] + new + s[m.end():]
        if path.endswith(".rs") and not text.startswith("concat!"):
            out = rewrap(out, m.start())
        if apply:
            write(path, out)
    print(f"comments: {done} references to Go files")


def ci(apply):
    path = ".github/workflows/ci.yml"
    s = read(path)
    out, n = re.subn(r"\n  # BEGIN Go version.*?# END Go version\n", "\n", s, flags=re.S)
    print(f"{path}: {'the Go job goes' if n else 'no Go job found'}")
    if n and apply:
        write(path, out.rstrip("\n") + "\n")


def gitignore(apply):
    s = read(".gitignore")
    keep = [l for l in s.splitlines() if l not in ("/secmail", "/mock-analyzer")]
    if "*.pid" not in keep:
        keep.append("*.pid")
    print(".gitignore: the Go binaries go, *.pid is added")
    if apply:
        write(".gitignore", "\n".join(keep) + "\n")


def unknown_test_data():
    """Files of the Go tree that Rust code reads, besides the known table."""
    bad = []
    for f in tracked():
        if f.startswith("rust/") and f.endswith((".rs", ".toml")):
            for i, line in enumerate(read(f).splitlines(), 1):
                if re.search(r"\.\./(internal|cmd)/", line) and OLD_TABLE not in line:
                    bad.append(f"{f}:{i}: {line.strip()}")
    return bad


def left():
    out = []
    for f in tracked():
        if NOT_GO.match(f) or f.startswith(("cmd/", "internal/")) or f in DELETE:
            continue
        try:
            lines = read(f).splitlines()
        except UnicodeDecodeError:
            continue
        for i, line in enumerate(lines, 1):
            if GO_PATH.search(line) and not KNOWN.search(line):
                out.append(f"{f}:{i}: {line.strip()[:150]}")
    return out


def anchor(heading):
    """As GitHub makes them."""
    h = re.sub(r"\[([^]]*)\]\([^)]*\)", r"\1", heading).strip().lower()
    return re.sub(r"[^\w\- ]", "", h).replace(" ", "-")


def broken_links():
    out = []
    docs = {f: re.sub(r"```.*?```", "", read(f), flags=re.S) for f in tracked() if f.endswith(".md")}
    anchors = {f: {anchor(h) for h in re.findall(r"^#+ +(.*)$", s, flags=re.M)} for f, s in docs.items()}
    for f, s in docs.items():
        for link in re.findall(r"\]\(([^)\s]+)\)", s):
            if re.match(r"[a-z]+:", link):
                continue
            path, _, frag = link.partition("#")
            target = os.path.normpath(os.path.join(os.path.dirname(f), path)) if path else f
            if target.startswith("..") and os.path.basename(target) == "p1":
                continue  # the separate project, checked out next to this one
            if not os.path.exists(target):
                out.append(f"{f}: {link}: no such file")
            elif frag and target in anchors and frag not in anchors[target]:
                out.append(f"{f}: {link}: no such heading")
    return out


def main():
    apply = sys.argv[1:] == ["--apply"]
    if sys.argv[1:] and not apply:
        sys.exit(__doc__)
    os.chdir(git("rev-parse", "--show-toplevel").strip())
    if apply and git("status", "--porcelain"):
        sys.exit("the work tree is not clean")
    if bad := unknown_test_data():
        sys.exit("Rust still reads files of the Go version; move them first:\n  " + "\n  ".join(bad))

    if os.path.isdir(NEW_TABLE):
        print(f"{NEW_TABLE} exists: {OLD_TABLE} is deleted with the rest")
    else:
        print(f"{OLD_TABLE} -> {NEW_TABLE}")
        if apply:
            git("mv", OLD_TABLE, NEW_TABLE)
    phrases(apply)
    ci(apply)
    gitignore(apply)
    for p in DELETE:
        n = len(git("ls-files", p).splitlines())
        print(f"delete {p} ({n} files)")
        if apply and n:
            git("rm", "-rq", p)
    if apply:
        git("add", "-u")

    problems = left() if apply else []
    if problems:
        print("\nleft to look at by hand (paths of the Go version):\n  " + "\n  ".join(problems))
    links = broken_links()
    if links:
        print("\nbroken links:\n  " + "\n  ".join(links))
    if apply:
        print("\nnow: cargo fmt --check, clippy and test in rust/, then git diff --cached and commit")
    sys.exit(1 if apply and (problems or links) else 0)


if __name__ == "__main__":
    main()
