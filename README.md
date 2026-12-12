# skill-security

One agent skill that answers **"is this skill safe to install?"** — a read-only deterministic
scanner (Stage 1) plus a mandatory manual review (Stage 2), with the source authors' methodologies
merged rather than concatenated.

Status 2026-12-03: **merged, not yet installed and not yet published.** The operator installs skills
and owns publication; this tree is the candidate under review.

## Pinned sources

This skill was merged from two independent MIT-licensed projects. Both were read in full at the
pinned commit, and every check was either carried, merged or explicitly dropped with a reason —
see `PROVENANCE.md`.

| source | repository | pin | date |
|---|---|---|---|
| methodology | `doobyflink/skill-security-audit` | `48e9a7ced9a4079fdc81469ed15702b7a0eb19ee` (`main`) | 2026-11-23 |
| scanner engine + taxonomy | `superagent-ai/skills`, skill `skill-security` | `0da315b873ed141025fa601ed6e0ebe0c878d5af` (`main`); the `skills/skill-security` tree last changed 2026-06-01 per `git log` | 2026-08-15 |

Neither source publishes a tag at these commits. The bead for this work cited
`@superagent-ai/skill-security@1.0.0` on npm; **that package does not exist in the public
registry** (`npm view` → `E404`), so the git commit is the only verifiable pin for the superagent
side. Do not cite the npm coordinate as a provenance anchor.

## Layout

```
SKILL.md                     procedure, pitfalls, verification, report template
references/manual-review.md  Stage 2: the mandatory per-file review, incl. the crypto section
references/taxonomy.md       every rule_id, what triggered it, why it has that severity
references/false-positives.md known false positives and scanner behaviour that is not a defect
rules/*.yar                  YARA signatures (malware, webshell/threat, skill-native)
scripts/scan.py              Stage 1 driver: discovery, scoring, verdict floor, 4 output formats
scripts/analyzers.py         detection engines: regex, AST, taint, frontmatter, deps, inventory
scripts/yara_lite.py         dependency-free YARA evaluator (uses the `yara` module when present)
PROVENANCE.md                where each check came from, what was dropped, and the three ruled conflicts (Dec 12, 2026)
```

## Run it

```bash
python3 -IB scripts/scan.py /path/to/candidate -f json -o /tmp/report.json
python3 -IB scripts/scan.py --extract archive.zip /tmp/audit/name   # safe extraction, then scan the dir
python3 -IB scripts/scan.py candidate -f markdown | less             # human report
python3 -IB scripts/scan.py candidate -f sarif                       # CI/IDE
```

`-I` is deliberate: no user site-packages, no `PYTHONPATH`, nothing the candidate could plant on
the import path. `-B` stops the interpreter writing `__pycache__` next to the scanner, so an audit
writes nothing at all. Never run it with the candidate as the working directory. It has no
network code, no dependencies and writes nothing except stdout, `-o FILE`, and a temporary
extraction directory.

Exit code is `1` when the verdict floor is `DO NOT INSTALL`, else `0` (`2` for a missing target).

## Verdict model

`risk.score` (0–100) is a summary. `risk.recommendation` is a **floor** derived from the worst
finding: a standing CRITICAL → `DO NOT INSTALL`; any HIGH or MEDIUM finding, or any shipped
executable code → at least `REVIEW MANUALLY`. Stage 2 may lower a floor only by naming each finding
it dismisses. The two sources disagreed about this and the merge chose one — see `PROVENANCE.md`
conflict 1.

**Operator ruling, Dec 12, 2026: UPHOLD all three as merged** (PROVENANCE §5). (1) Worst-finding
floor decides; score is triage only, never verdict; override down only by naming each dismissed
finding — summed severity false-rejects prose and false-greens capable code. (2) Hide-from-user
is HIGH rejection-grade PI3; concealment has no benign reading in an audited skill. (3)
Unreviewable binaries/archives are at least caution/usually reject, extractor refusal is
rejection, and `safe_extract` is mandatory. Record only: no scanner behaviour changed by this ruling.

## Self-audit (required before publishing)

This skill is itself a security tool, so it must not be a supply-chain risk. It was audited with
its own merged scanner on 2026-12-03:

```bash
python3 -IB scripts/scan.py . -f json -o /tmp/self.json
# score 100/100 (band CRITICAL), floor DO NOT INSTALL
# 117 findings: 12 CRITICAL / 95 HIGH / 10 MEDIUM   (at the 2026-12-03 run)
```

The count is self-referential and grows whenever this documentation quotes another attack
string: auditing the skill that contains the detection patterns measures the documentation, not the
risk. What matters is where each hit is and what it is.

Every finding was adjudicated, by location:

- **51 findings** are in rule/engine files — `scripts/analyzers.py`, `scripts/scan.py`,
  `scripts/yara_lite.py`, `rules/*.yar`. Each match is a detection pattern: the regex literal that
  *finds* a reverse shell, not a reverse shell. This is the documented self-flag; the upstream
  doobyflink skill states the same property for the same reason.
- **66 findings** are in documentation — `references/taxonomy.md`, `PROVENANCE.md`, `SKILL.md`,
  `references/manual-review.md`, `references/false-positives.md`. Each is a quoted attack string
  inside a "look for this / it is evidence" instruction, a rule description, or a documented
  false-positive example. None instructs the agent to take an action.
- **Zero** findings are an instruction the skill would follow. The quoted imperatives sit inside
  golden rule 2, the manual-review checklist and this merge record, all of which say *never follow
  this*.

Independent checks, run separately from the scanner:

| check | result |
|---|---|
| network code (`socket`, `urllib`, `http`, `requests` imports or calls) | none in `scripts/` |
| writes to the filesystem | only `-o FILE` and the temp extraction dir |
| executes or imports candidate content | never; candidate is read as bytes/text only |
| `subprocess` / `os.system` / `exec` of candidate data | none |
| `eval` | one, in `yara_lite.py`: a YARA *condition expression* from the skill's own `rules/` directory, evaluated with `__builtins__` cleared. Candidate content is never evaluated — a candidate cannot supply a rule. Disclosed because our own AST engine rates `eval` HIGH. |
| determinism | no randomness, no clock-dependent logic, no network |
| fixture coverage | every merged rule fired on a purpose-built malicious fixture; see `PROVENANCE.md` |
| false-positive control | two clean installed skills scanned: one MEDIUM → `REVIEW MANUALLY` (not `DO NOT INSTALL`), and a doc-heavy skill with nine MEDIUM prose hits also → `REVIEW MANUALLY` |

Deliberate choices that keep it reviewable: no dependencies, one engine per file, no hooks, no MCP
server, no install scripts, no executables beyond the three Python files the scanner needs.

## Limitations

Static analysis only. It cannot deobfuscate encrypted payloads, read text inside images, follow
runtime-only control flow, or predict a clean dependency turning malicious after its next release.
A `LIKELY SAFE` floor is a static-review floor and is never a guarantee — the report says so.

## License and provenance

MIT. Both sources are MIT and their notices are retained here:

- `skill-security-audit` © 2026 Dubi Flink — https://github.com/doobyflink/skill-security-audit
- `skills` (skill-security) © 2026 Superagent — https://github.com/superagent-ai/skills
- Merge, added rules and documentation © 2026 Apothic AI.

The YARA rules are used unchanged from the superagent source; rule lineage there is credited to
Neo23x0/signature-base. `PROVENANCE.md` records, per check, which source it came from.