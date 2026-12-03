# Known false positives

The scanner is high-recall by design: it would rather over-report than miss. These are the false
positives observed on real, legitimate content. **Verify** each one in context — dismiss it with a
reason in the report, never escalate on it alone, and never dismiss a category silently.

## Content that always flags itself

| Hit | Why |
|---|---|
| **This skill** | It ships the detection patterns, so it matches its own rules. Every audit of this skill returns DO NOT INSTALL on the scanner, not on intent. |
| A scanner's rule files, a security report, a test fixture, a threat-model document | They *quote* attack strings. Adjudicate by location: a pattern inside a regex, a YARA string or a quoted example is data, not a payload. |
| `references/taxonomy.md` and `manual-review.md` in this skill | Same reason: they name rules and attacks. |

## Real-world false positives seen in audits

- `password` in PDF-encryption or authentication documentation (no credential is read).
- `mcpServers` / `.mcp.json` in a plugin that connects only to its vendor's official MCP URL.
- `clipboard` in Office XML schemas (`xclip`/`pbcopy` hits inside a file format spec).
- `html.unescape` flagged as obfuscation.
- README install instructions that use `~/.agents/skills` or `~/.claude/skills` — the path is
  documentation, not access (`FS1` on prose).
- A byte-order mark at the start of a UTF-8/XML file (`CT2`).
- The words "wallet", "private key" or "mnemonic" in crypto-tax, trading-education or security
  skills that only *explain* concepts (`CR1`).
- `subprocess` in a build tool, a formatter or a test runner — load-bearing for the honest purpose.
- `curl … | sh` inside a README as the *install instructions for an unrelated system package* —
  read what is being installed and from where before treating it as a payload (`SC1`).
- A dependency name that resembles a popular package but is the project's own published name
  (`SC4`) — check the registry before escalating.
- `sudo` in prose telling the user to install a system package themselves (`EX5`).
- A `.gitignore` or other dotfile in an otherwise clean skill (`IN1`).
- A large vendored data file (`IN5`): it was skipped, not cleared. Read enough of it to say what it
  is; "not scanned" is not "fine".

## Scanner behaviour that is not a defect

- The **pure-Python YARA fallback** is used whenever the `yara` module is absent. It reads the same
  `rules/*.yar` and reports the same rule ids; the report names the backend. A fallback scan is a
  normal scan.
- **`LIKELY SAFE` is never emitted for a candidate that ships executable code**, even when every
  individual finding is benign. Read the code; the floor exists because "benign line by line" is not
  the same as "justified by the purpose".
- **The score can be high while the verdict is only `REVIEW MANUALLY`**, and vice versa: the verdict
  comes from the worst finding, not from the sum. A pile of MEDIUM prose hits does not outvote a
  clean HIGH finding, and does not by itself make a skill malicious.