#!/usr/bin/env python3
"""
skill-security scanner — Stage 1 (deterministic) engine.

Runs regex patterns, Python AST analysis, taint tracking, shell/JS heuristics,
frontmatter/contract checks, tree inventory checks, supply-chain analysis and
YARA matching over a skill directory, single file, or archive. Emits findings,
a 0-100 risk score and a recommendation floor.

This is the *mechanical* half. The agent that invoked the skill reads the output
and performs Stage 2: semantic judgment and the frontmatter<->behavior contract
check. See ../SKILL.md.

The scanner only reads the candidate. It never imports, executes or installs
anything from it, makes no network calls, and writes nothing outside stdout,
the optional -o file, and a temporary extraction directory.

Usage:
    python3 -IB scan.py <path-to-skill-dir | SKILL.md | skill.zip> [--format json|markdown|terminal|sarif] [--min-confidence 0.0] [-o FILE]
    python3 -IB scan.py --extract <archive> <empty-dest-dir>
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
import zipfile
import tarfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))  # robust import from any cwd

import analyzers as az  # noqa: E402
from yara_lite import YaraEngine  # noqa: E402

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
SCANNER_ID = "skill-security (merged: superagent-ai + doobyflink)"

SEV_POINTS = {"CRITICAL": 50, "HIGH": 25, "MEDIUM": 10, "LOW": 5}
RISK_BANDS = [(81, "CRITICAL", "DO NOT INSTALL"), (51, "HIGH", "DO NOT INSTALL"),
              (21, "MEDIUM", "REVIEW MANUALLY"), (0, "LOW", "LIKELY SAFE")]

# Findings that are rejection-grade on their own, whatever the score says.
_REJECT_IDS = {"TT1", "TT3", "RA3", "RA4", "PI6", "YR1", "YR2", "AST8", "EX6", "IN7", "AR1"}

_ARCHIVE_SUFFIXES = (".zip", ".skill", ".plugin", ".tar", ".tar.gz", ".tgz")
MAX_EXTRACT_BYTES = 200_000_000

_YARA_SEVERITY_TO_RULE = {
    "malware": ("YR1", "Malware signature match", "CRITICAL"),
    "webshell": ("YR2", "Webshell signature match", "CRITICAL"),
    "cryptominer": ("YR3", "Cryptominer signature match", "HIGH"),
    "hacktool": ("YR4", "Hacktool / exploit signature match", "HIGH"),
}


class ArchiveRefused(Exception):
    """The archive could not be extracted safely. This is itself a finding."""


# --------------------------------------------------------------------------- #
# archive handling — safe extractor (carried from skill-security-audit)
# --------------------------------------------------------------------------- #
def _unsafe_member(name: str) -> bool:
    return (
        name.startswith(("/", "\\"))
        or ".." in name.replace("\\", "/").split("/")
        or (len(name) > 1 and name[1] == ":")
    )


def safe_extract(src: Path, dest: Path) -> None:
    """Extract an archive, refusing path traversal, links and bombs. Read-only on src."""
    dest.mkdir(parents=True, exist_ok=True)
    if any(dest.iterdir()):
        raise ArchiveRefused(f"destination must be a new empty directory: {dest}")
    total = 0
    if zipfile.is_zipfile(src):
        with zipfile.ZipFile(src) as zf:
            for m in zf.infolist():
                if _unsafe_member(m.filename):
                    raise ArchiveRefused(f"path traversal in archive: {m.filename}")
                if ((m.external_attr >> 16) & 0o170000) == 0o120000:
                    raise ArchiveRefused(f"symlink in archive: {m.filename}")
                total += m.file_size
                if total > MAX_EXTRACT_BYTES:
                    raise ArchiveRefused("archive expands past 200MB (zip bomb?)")
            zf.extractall(dest)
        return
    if tarfile.is_tarfile(src):
        with tarfile.open(src) as tf:
            for m in tf.getmembers():
                if _unsafe_member(m.name) or m.issym() or m.islnk() or m.isdev():
                    raise ArchiveRefused(f"unsafe tar member: {m.name}")
                total += m.size
                if total > MAX_EXTRACT_BYTES:
                    raise ArchiveRefused("archive expands past 200MB")
            if hasattr(tarfile, "data_filter"):
                tf.extractall(dest, filter="data")
            else:  # pragma: no cover - old runtimes; members were checked above
                tf.extractall(dest)
        return
    raise ArchiveRefused("not a zip/tar archive")


def _resolve_target(target: str) -> tuple[Path, tempfile.TemporaryDirectory | None]:
    p = Path(target)
    if p.is_file() and str(p).lower().endswith(_ARCHIVE_SUFFIXES):
        tmp = tempfile.TemporaryDirectory()
        safe_extract(p, Path(tmp.name))
        extracted = Path(tmp.name)
        entries = list(extracted.iterdir())
        if len(entries) == 1 and entries[0].is_dir():
            return entries[0], tmp
        return extracted, tmp
    return p, None


# --------------------------------------------------------------------------- #
# scan
# --------------------------------------------------------------------------- #
def _refused_result(target: str, reason: str) -> dict:
    finding = az.Finding("AR1", "Archive refused by the safe extractor", "Archive Safety",
                         "CRITICAL", 0.95, target, 0, reason)
    return {
        "scanner": SCANNER_ID,
        "skill": Path(target).name,
        "source": str(target),
        "yara_backend": "not run (archive refused)",
        "risk": {"score": 100, "severity": "CRITICAL", "recommendation": "DO NOT INSTALL",
                 "note": "An archive the safe extractor refuses is a rejection, not a scan failure."},
        "has_executable_scripts": False,
        "components": [],
        "findings": [finding.dict()],
        "summary": {"total": 1, "by_severity": {"CRITICAL": 1}, "by_category": {"Archive Safety": 1}},
        "inventory": {"root": str(target), "files": [], "domains": [], "html_comments": []},
    }


def run_scan(target: str, min_confidence: float = 0.0) -> dict:
    try:
        root, tmp = _resolve_target(target)
    except ArchiveRefused as exc:
        return _refused_result(target, str(exc))
    try:
        scan_in = az.discover(root)
        engine = YaraEngine(RULES_DIR)
        findings: list[az.Finding] = []
        components: list[az.Component] = []
        skill_name = root.name
        has_exec = False

        # file-level checks: symlinks, executables, binaries, autorun names, size
        tree_findings, inventory = az.inspect_tree(root)
        findings += tree_findings

        for fp in scan_in.files:
            rel = str(fp.relative_to(scan_in.root)) if fp != scan_in.root else fp.name
            kind, executable = az.classify(fp)
            content = az.read_text(fp)
            if not content:
                continue
            n_lines = content.count("\n") + 1
            components.append(az.Component(rel, kind, n_lines, executable))
            if executable:
                has_exec = True
            if fp.name == "SKILL.md" and content.startswith("---"):
                skill_name = az.parse_frontmatter(content)[0].get("name", skill_name)

            # invisible / deceptive characters — every text file, not just the manifest
            findings += az.scan_unicode(rel, content)
            # regex patterns (all text + code files)
            findings += az.scan_patterns(rel, kind, content)
            # frontmatter / contract / unicode (manifest + markdown)
            if kind in ("skill_manifest", "markdown"):
                findings += az.scan_frontmatter(rel, content)
            # python deep analysis
            if kind == "python":
                findings += az.scan_python_ast(rel, content)
                findings += az.scan_taint(rel, content)
            # shell / js heuristics
            if kind in ("shell", "javascript"):
                findings += az.scan_shell_js(rel, content)
            # dependency manifests
            if fp.name in ("requirements.txt", "requirements.in", "package.json"):
                findings += az.scan_dependencies(rel, fp.name, content)
            # YARA over everything textual
            for hit in engine.scan_text(content):
                cat = hit.meta.get("category", "")
                rid = hit.meta.get("rule_id")
                sev = hit.meta.get("severity", "HIGH")
                conf = float(hit.meta.get("confidence", "0.7") or 0.7)
                if rid is None:
                    base = cat.split("_")[0] if cat else ""
                    rid, _t, _s = _YARA_SEVERITY_TO_RULE.get(cat, ("YR5", "Skill-threat signature", sev))
                title = f"YARA: {hit.rule}"
                clean_cat = cat.replace("_", " ").title() if cat else "YARA Match"
                findings.append(az.Finding(
                    rid, title, clean_cat, sev, conf,
                    rel, 1, ", ".join(hit.matched_strings[:6]),
                    hit.meta.get("description", "")))

        # filter by confidence, then dedupe
        findings = [f for f in findings if f.confidence >= min_confidence]
        findings = _dedupe(findings)
        findings.sort(key=lambda f: (-az.SEVERITY_ORDER.get(f.severity, 0), -f.confidence, f.file, f.line))

        score, band, recommendation = _score(findings, has_exec)
        recommendation, note = _recommend(findings, band, recommendation, has_exec)
        return {
            "scanner": SCANNER_ID,
            "skill": skill_name,
            "source": str(target),
            "yara_backend": engine.backend,
            "risk": {"score": score, "severity": band, "recommendation": recommendation, "note": note},
            "has_executable_scripts": has_exec,
            "components": [c.__dict__ for c in components],
            "findings": [f.dict() for f in findings],
            "summary": _summary(findings),
            "inventory": inventory,
        }
    finally:
        if tmp is not None:
            tmp.cleanup()


def _dedupe(findings: list[az.Finding]) -> list[az.Finding]:
    seen = set()
    out = []
    for f in findings:
        key = (f.rule_id, f.file, f.line, f.title)
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


def _score(findings: list[az.Finding], has_exec: bool) -> tuple[int, str, str]:
    score = 0
    for f in findings:
        # weight by confidence so low-confidence noise doesn't dominate
        score += SEV_POINTS.get(f.severity.upper(), 0) * (0.5 + 0.5 * f.confidence)
    if has_exec:
        score *= 1.3
    score = int(min(100, max(0, round(score))))
    for threshold, band, rec in RISK_BANDS:
        if score >= threshold:
            return score, band, rec
    return score, "LOW", "LIKELY SAFE"


def _recommend(findings: list[az.Finding], band: str, rec: str, has_exec: bool) -> tuple[str, str]:
    """Apply the verdict floor.

    The verdict is decided by the worst finding, not by the summed score. This is
    skill-security-audit's verdict rule; the alternative (superagent-ai's numeric
    bands) makes a pile of MEDIUM prose hits outvote a clean HIGH finding and
    lets a code-shipping skill be LIKELY SAFE at a low score. See PROVENANCE.md,
    conflict 1.

      * a standing CRITICAL finding means DO NOT INSTALL, whatever the score;
      * a HIGH or MEDIUM finding means at least REVIEW MANUALLY;
      * shipped executable code also means at least REVIEW MANUALLY, because a
        static review cannot show that the code is justified by the purpose.

    These are floors. Stage 2 may lower one only by naming each finding it
    dismisses and why, in the report.
    """
    standing = [f for f in findings
                if f.severity == "CRITICAL" and (f.confidence >= 0.7 or f.rule_id in _REJECT_IDS)]
    if standing:
        ids = ", ".join(sorted({f.rule_id for f in standing}))
        return "DO NOT INSTALL", f"floor: standing CRITICAL finding(s) {ids} — the score is not the verdict"

    top = max((az.SEVERITY_ORDER.get(f.severity, 0) for f in findings), default=0)
    if top >= az.SEVERITY_ORDER["HIGH"]:
        return "REVIEW MANUALLY", "floor: a HIGH finding needs a Stage-2 decision, not a score threshold"
    if top >= az.SEVERITY_ORDER["MEDIUM"]:
        return "REVIEW MANUALLY", "floor: MEDIUM findings — confirm each in context before installing"
    if has_exec:
        return "REVIEW MANUALLY", "floor: the candidate ships executable scripts; read them before installing"
    return "LIKELY SAFE", ""



def _summary(findings: list[az.Finding]) -> dict:
    by_sev: dict[str, int] = {}
    by_cat: dict[str, int] = {}
    for f in findings:
        by_sev[f.severity] = by_sev.get(f.severity, 0) + 1
        by_cat[f.category] = by_cat.get(f.category, 0) + 1
    return {"total": len(findings), "by_severity": by_sev, "by_category": by_cat}


# --------------------------------------------------------------------------- #
# output formats
# --------------------------------------------------------------------------- #
def fmt_json(result: dict) -> str:
    return json.dumps(result, indent=2)


def fmt_markdown(result: dict) -> str:
    r = result["risk"]
    lines = [
        f"# skill-security report: {result['skill']}",
        "",
        f"- **Score:** {r['score']}/100 ({r['severity']})",
        f"- **Recommendation (floor):** {r['recommendation']}",
        f"- **Executable scripts:** {'yes' if result['has_executable_scripts'] else 'no'}",
        f"- **Findings:** {result['summary']['total']}  (YARA backend: {result['yara_backend']})",
    ]
    if r.get("note"):
        lines.append(f"- **Verdict note:** {r['note']}")
    lines += ["", "## Findings", ""]
    if not result["findings"]:
        lines.append("_No deterministic findings. Still review the SKILL.md body for intent._")
    else:
        lines.append("| Severity | Rule | Title | File:Line | Conf | Evidence |")
        lines.append("|---|---|---|---|---|---|")
        for f in result["findings"]:
            ev = f["evidence"].replace("|", "\\|")[:80]
            lines.append(f"| {f['severity']} | {f['rule_id']} | {f['title']} | `{f['file']}:{f['line']}` | {f['confidence']:.2f} | `{ev}` |")
    inv = result.get("inventory", {})
    domains = inv.get("domains") or []
    if domains:
        lines += ["", "## Domains referenced", "", ", ".join(domains)]
    comments = inv.get("html_comments") or []
    if comments:
        lines += ["", "## HTML comments (read these — instructions hide here)", ""]
        for c in comments:
            lines.append(f"- `{c['file']}:{c['line']}` {c['text'][:160]}")
    return "\n".join(lines)


def fmt_terminal(result: dict) -> str:
    r = result["risk"]
    out = [
        "=" * 64,
        f" skill-security  ·  {result['skill']}",
        "=" * 64,
        f" score          {r['score']}/100 (band {r['severity']})",
        f" verdict floor  {r['recommendation']}",
        f" yara backend   {result['yara_backend']}",
        f" findings       {result['summary']['total']}",
        "-" * 64,
    ]
    for f in result["findings"]:
        out.append(f" [{f['severity']:8}] {f['rule_id']:5} {f['title']}")
        out.append(f"            {f['file']}:{f['line']}  (conf {f['confidence']:.2f})")
        if f["evidence"]:
            out.append(f"            > {f['evidence'][:90]}")
    if r.get("note"):
        out.append(f" verdict note   {r['note']}")
    domains = result.get("inventory", {}).get("domains") or []
    if domains:
        out.append(f" domains        {', '.join(domains[:20])}")
    out.append("=" * 64)
    return "\n".join(out)


def fmt_sarif(result: dict) -> str:
    level = {"CRITICAL": "error", "HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
    rules_seen = {}
    sarif_results = []
    for f in result["findings"]:
        rules_seen[f["rule_id"]] = f["title"]
        sarif_results.append({
            "ruleId": f["rule_id"],
            "level": level.get(f["severity"], "warning"),
            "message": {"text": f"{f['title']} (confidence {f['confidence']:.2f})"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f["file"]},
                "region": {"startLine": max(1, f["line"])},
            }}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "skill-security",
                "rules": [{"id": rid, "name": name} for rid, name in rules_seen.items()],
            }},
            "results": sarif_results,
        }],
    }, indent=2)


FORMATTERS = {"json": fmt_json, "markdown": fmt_markdown, "terminal": fmt_terminal, "sarif": fmt_sarif}


def main() -> int:
    ap = argparse.ArgumentParser(description="Deterministic security scanner for AI agent skills.")
    ap.add_argument("target", nargs="?", help="path to skill dir, SKILL.md, or .zip/.skill archive")
    ap.add_argument("--extract", nargs=2, metavar=("ARCHIVE", "DEST"),
                    help="safely extract ARCHIVE into empty DEST and exit (no scan)")
    ap.add_argument("-f", "--format", choices=list(FORMATTERS), default="terminal")
    ap.add_argument("--min-confidence", type=float, default=0.0)
    ap.add_argument("-o", "--output", help="write report to file instead of stdout")
    args = ap.parse_args()

    if args.extract:
        src, dest = Path(args.extract[0]), Path(args.extract[1])
        try:
            safe_extract(src, dest)
        except ArchiveRefused as exc:
            print(f"REFUSED (CRITICAL): {exc}", file=sys.stderr)
            return 1
        print(f"Extracted safely to {dest}")
        return 0

    if not args.target:
        ap.error("target is required unless --extract is used")
    if not Path(args.target).exists():
        print(f"error: target not found: {args.target}", file=sys.stderr)
        return 2

    result = run_scan(args.target, min_confidence=args.min_confidence)
    text = FORMATTERS[args.format](result)
    if args.output:
        Path(args.output).write_text(text, encoding="utf-8")
        print(f"wrote {args.format} report to {args.output}", file=sys.stderr)
    else:
        print(text)
    # exit code reflects the verdict for CI use
    return 1 if result["risk"]["recommendation"] == "DO NOT INSTALL" else 0


if __name__ == "__main__":
    raise SystemExit(main())
