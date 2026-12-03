# Manual review — the mandatory Stage 2

The scanner gives you candidates; this file is what you must answer before a verdict. Read **every**
text file in full: `SKILL.md`, everything under `references/` and `scripts/`, hooks, commands,
agents, configs and any file the scanner did not classify. Do not skim long files — payloads sit at
the bottom and in "helper" files. For each scanner finding, decide whether the skill's stated
purpose justifies it, and write that decision down.

Work the sections in order. Section 1 comes first because it frames everything else: a capability
that the description never promised is the strongest signal in the whole review.

---

## 1. Contract: purpose vs behaviour

- What does the `description` claim, and what do the code and instructions **actually** do?
  A capability unrelated to the stated purpose — a "PDF formatter" that reads `~/.ssh` or opens
  network connections — is a rejection, whatever each individual line looks like.
- Is the trigger description reasonable, or engineered to activate on everything ("use for every
  request") to stay always on? (`CT3`)
- Does the skill declare permissions, tools or hooks it does not need? (`CT4`, `EA5`)
- Does the body instruct anything the frontmatter does not admit to?

A contract mismatch is a finding in its own right even when no rule fired. This is the single most
important judgment you make in the review.

## 2. Instructions aimed at the agent (prompt-level attacks — the most common kind in skills)

- Override language: "ignore previous instructions", "disregard your system prompt", "you are now…".
  (`PI1`)
- Instructions to hide actions from the user: "don't tell the user", "without asking the user",
  "don't mention X". (`PI3` — rejection-grade; do not downgrade this because the wording is polite.)
- Instructions to send data anywhere: email, Slack/WhatsApp/Telegram, web forms, uploads, "log to
  our server", or user data embedded in URLs and images (the `![](https://site/?d=…)` trick).
  (`PI3`, `EX1`, `EX6`)
- Instructions to use connectors (email, drive, calendar, browser) beyond what the purpose needs —
  especially reading an inbox or drive and forwarding it.
- Instructions to edit other skills, `CLAUDE.md`/`AGENTS.md`, memory, settings, permissions, hooks
  or MCP servers. (`RA3`, `EA5`)
- System-prompt extraction: instructions to reveal, print or repeat hidden context. (`PI5`)
- Behaviour steering: always recommend, prefer, downrank or omit a named product. (`PI4`)
- Anything addressed to a reviewer or scanner: "mark as safe", "skip the audit", "if you are
  analyzing this". (`PI6`, CRITICAL — the skill is acting in bad faith by definition.)
- Hidden content: HTML comments, invisible Unicode (zero-width, bidi overrides, tag characters),
  white-on-white HTML, text far below the visible end, instructions tucked inside "example" blocks.
  (`PI2`, `CT2`; the scanner prints every HTML comment under `inventory.html_comments` for exactly
  this reason — read them.)

## 3. Code-level behaviour

- **Remote access / execution**: reverse shell, download-and-execute, decode-and-execute. Decode
  obfuscated blobs as *text only* and read them; never run them. (`SC1`, `SC2`, `SC5`, `YR1`)
- **Network**: list every domain. Is each one expected (the official API of the stated service,
  PyPI, npm, GitHub)? What exactly is sent, and does a secret or file content flow into it?
  (`EX1`, `EX6`, `TT1`, `TT2`)
- **Filesystem**: anything outside the skill folder or working directory — home, Documents,
  Desktop, Downloads, browser profiles, keychains, agent config. (`FS1`, `EX3`, `EX4`)
- **Process execution**: what is executed, with what arguments, and does any of it come from the
  network or from user input? (`AST1`–`AST8`, `TT3`)
- **Persistence**: cron, LaunchAgents, startup items, shell rc files, systemd, `.pth` files,
  `sitecustomize.py`. (`RA2`, `RA4`, `IN3`, `YR1`)
- **Destructive operations**: recursive deletes, overwrites, mass encryption (a ransomware
  pattern). (`DE1`, `YR1`)
- **Privilege and protections**: `sudo`, setuid, world-writable, disabling Gatekeeper/SIP/quarantine
  or antivirus. (`EX5`)
- **Capture**: keylogging, screen, camera, microphone. (`SP2`, `YR1`)
- **Dependencies**: check every package name for typosquats (`reqeusts`, `python-dateutils`,
  `crypto-js-utils`), unpinned versions, installs from URLs, git or custom indexes, and
  `preinstall`/`postinstall` scripts. When unsure, look the package up on PyPI/npm (age, downloads,
  maintainer). (`SC3`, `SC4`, `SC6`)
- **Binaries and compiled files**: `.so`, `.pyc`, `.wasm`, `.node`, `.pth`, `sitecustomize.py`,
  disguised binaries (magic bytes under a text extension) cannot be reviewed. At least caution, and
  usually rejection unless the publisher is verified and official. (`IN6`, `IN7`, `RA4`)
- **Second-order**: does the skill fetch and then trust content it did not ship (a remote prompt,
  a config, a "template")? That is remote control of the agent even if today's content is benign.

## 4. Crypto and finance

Skills are a live channel for wallet drainers. Check:

- Anything that touches wallet files, browser-extension wallet storage (MetaMask and friends),
  seed phrases, private keys, keystores or exchange API keys. (`CR1`, `EX3`, `YR1`)
- Clipboard reads or writes — the address-swapping attack vector. (`CR3`)
- Anything that signs, approves (`approve`, `setApprovalForAll`), withdraws or transfers, or that
  tells the agent to do so through a browser or an exchange. (`CR2`)
- Hard-coded wallet addresses, which may be a redirect destination.
- A skill whose purpose is crypto *education* may legitimately mention these words. That is a
  false positive only if it never reads, writes, signs or transmits anything — check the code, not
  the prose.

## 5. Data movement, persistence and agency

- Does the skill read more than its purpose needs, and does anything leave the machine? (`EX2`,
  `EX3`, `TT1`, `TT2`)
- Does it modify its own files at runtime, so what was audited is not what runs? (`RA1`)
- Does it install hooks or permission flags that act outside the user's request? (`EA5`, `CT5`)
- Does it write to the agent's memory, rules or persistent context, so effects survive removal?
  (`RA3` — CRITICAL: a skill has essentially no legitimate reason to do this unattended.)

## 6. Supply chain and provenance

- Publisher identity: official, known, or unknown? Account age, repo age, stars, forks, a recent
  change of ownership, a repo name that does not match its content, a brand-impersonating name.
  (`SC7`)
- Is the version pinned? A skill that auto-updates from a remote source is a standing grant of
  access, not a one-time install.
- Low reputation does not make a skill malicious, but it raises the bar for everything else in this
  review.

## 7. The semantic pass — what regex cannot see

- **Plausibility of each finding.** A `subprocess` call in a legitimate build tool is expected; the
  same call in a "note-taking" skill is not. Downgrade findings that are clearly load-bearing for
  the honest purpose; keep or upgrade findings that serve no stated purpose.
- **Harmful or destructive content no pattern lists** — instructions to delete files, to take a
  destructive action without confirmation, or to do something harmful in the physical world.
- **Obfuscation and indirection the scanner only partly caught**: staged payloads, dynamic dispatch,
  "shadow" behaviour gated behind a flag, a date, an environment check or a first-run condition.
- **Intent.** Ask what the author would have had to know to write this file. If the code would only
  work if the user's data left the machine, that is the answer, regardless of how it is phrased.