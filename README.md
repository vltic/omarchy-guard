# omarchy-guard

Pinned, human-gated updates for third-party [Omarchy](https://omarchy.org) plugins.

Omarchy plugins are git repos cloned into `~/.config/omarchy/plugins/<id>/` that
run **unsandboxed, as your user, inside your long-lived shell process**. The
stock workflow is `omarchy plugin add <url>` then `omarchy plugin update`, which
fast-forwards to whatever upstream pushed. That means the code you audited is not
necessarily the code you are running.

The guard closes that gap: every plugin is pinned to an exact audited commit SHA
and installed as a plain **non-git** copy, which makes `omarchy plugin update`
skip it entirely. New upstream commits are detected, diffed and triaged, but
nothing reaches disk until you say so.

## Trust model — read this first

**What the guard gives you:** the code on disk is exactly the code that was
reviewed, and a new upstream commit cannot replace it without an explicit human
step. Local modification of an installed plugin is detected.

**What it does not give you:** containment. A plugin you have approved and
enabled is trusted code running as you. The guard cannot sandbox it, and it
cannot make a malicious-but-approved plugin safe. It defends against *unreviewed
change*, not against a bad decision.

**The AI triage is triage, never approval.** It reads untrusted repository
content and can be wrong or be manipulated. The raw diff is stored beside every
report precisely so the human step is a real check rather than a rubber stamp.

## Install

```bash
ln -sf "$PWD/omarchy-guard" ~/.local/bin/omarchy-guard
omarchy-guard install-timer     # daily check + desktop notification + bar widget
```

`install-timer` also enables the bundled top-bar widget (`widget/`), symlinked
into `~/.config/omarchy/plugins/` rather than added via `omarchy plugin add`, so
it stays a plain non-git copy like everything else the guard installs. It's
read-only status — pinned plugins, pending updates, unmanaged plugins — nothing
about adoption moves through the bar.

Requires `git`, `python3`, and Omarchy's `omarchy-plugin-validate`. The AI triage
step additionally needs at least one supported AI CLI installed; without one,
`review` still produces the diff and simply refuses to mark the candidate
reviewed.

### AI triage: supported agents

`review` can run its triage through any of **claude, codex, gemini, grok,
copilot, opencode, crush**. They are not equally trustworthy for this job —
this step hands an *untrusted* repository to the CLI and has to stop it from
steering or executing code through the review itself (see "How it is
hardened" below), and the CLIs differ a lot in what they let you lock down.
`claude` is the original, most-hardened integration; the others were added
afterward from each CLI's own `--help`/docs (spot-checked live where
credentials were available, not exhaustively). Pick one with `--agent <name>`
or the `OMARCHY_GUARD_AGENT` environment variable. Left unset, `review` skips
agents without confirmed read-only confinement and selects the first installed
eligible agent in this order: `claude`, `copilot`, `gemini`, `grok`.

Three of them — `codex`, `opencode` and `crush` — do not have confirmed
read-only confinement, which means triage may let the repository under review
run commands on this machine. The reason differs by agent, and so does how bad
it is. For `opencode` and `crush` no read-only mode exists at all, so there is
nothing to confirm — the exposure is real, not hypothetical. For `codex` the
`--sandbox read-only` mode is documented and may well hold; what is unverified
is its interaction with `--add-dir`, which codex's own docs describe as making
a directory *writable* — and that directory is the candidate tree. So codex is
**unverified, not known-unconfinable**. It is grouped with the other two
because the gate asks only whether confinement is *confirmed*, and a guarantee
consumed as a promise has to be earned rather than assumed. All three are
**never selected automatically**, and naming one
explicitly also requires `--allow-unsafe-agent` (or
`OMARCHY_GUARD_ALLOW_UNSAFE_AGENT=1`). The report's hardening caveat is printed
after the agent has already run, so for this particular gap a caveat is
disclosure rather than protection; the opt-in is the protection. They stay
available for anyone who has weighed that and decided it is fine.

For every other gap an agent can't match against `claude` — an isolated working
directory so the candidate's own config can't auto-load, a confirmed
structured-output contract, blocked network access — `review` still runs it
rather than refusing, but the report is prefixed with exactly which guarantees
are missing for that run, so the gap is visible to the human reviewer, not
silently assumed away. `crush` in particular has an open question beyond needing
the opt-in: the documented `--yolo`/`-y` flag for bypassing its permission
prompts errors as unknown on the version this was built against, so it isn't
passed, and whether `crush run` then hangs, skips, or allows tool calls without
it was never confirmed live. Treat it as unverified until someone with crush
credentials checks.

Known gap: on a machine where `gemini` is a wrapper around Google's Antigravity
CLI (`agy`), the `gemini` profile's flags (`--approval-mode`,
`--include-directories`, `--skip-trust`) do not exist and the run fails closed —
triage simply doesn't happen. Antigravity needs its own profile with its own
verified hardening flags (`--mode plan`, `--add-dir`, `--sandbox`), not a
patched `gemini` argv, since none of `gemini`'s hardening claims have been
confirmed to hold for `agy`.

## Workflow

```bash
# 1. Audit a repo at a specific commit (however you like), then enroll it:
omarchy-guard enroll https://github.com/Woogy7/omarchy-vitals \
    --commit 960f900b0ab730eda66f986aceddeb7b55ebfd5c \
    --report ./my-audit.md

omarchy plugin enable io.github.woogy7.vitals

# 2. The daily timer polls and notifies. Or check by hand:
omarchy-guard check --notify

# 3. When an update appears, review it (fetch + diff + AI triage):
omarchy-guard review io.github.woogy7.vitals
omarchy-guard diff  io.github.woogy7.vitals     # read the real diff yourself

# 4. Only then:
omarchy-guard adopt io.github.woogy7.vitals
omarchy restart shell

# If the update turns out badly, go back to the commit you were on:
omarchy-guard rollback io.github.woogy7.vitals --list
omarchy-guard rollback io.github.woogy7.vitals
```

Rollback re-fetches the earlier commit from the remote rather than restoring the
local backup directory: the pin is a claim about a specific upstream commit, and
re-fetching re-establishes that claim instead of trusting a folder that has been
sitting in the plugins directory. If upstream no longer serves that commit, the
backup path is reported so that trusting it stays an explicit decision.

`enroll` with no `--commit` pins the current tip of the tracked ref. Pass
`--ref refs/tags/v1.2.0` to track tags instead of a branch.

## Commands

| Command | Purpose |
|---|---|
| `enroll <url>` | Register a pin and install it. `--commit`, `--ref`, `--id`, `--report`, `--force` |
| `check` | Poll every remote; record candidates, detect drift, notify. Never installs |
| `review <id>` | Fetch the candidate, build a diff, run the AI triage, write a report. `--agent` |
| `adopt <id>` | Install the reviewed candidate. Requires confirmation |
| `rollback <id>` | Return to a previously approved commit. `--list`, `--to <sha>` |
| `summary` | Read-only JSON snapshot for a UI |
| `list` / `status <id>` | Show pins and state |
| `report <id>` / `diff <id>` | Print the stored report or diff |
| `remove <id>` | Unenroll (leaves the installed copy alone) |
| `install-timer` | Install the daily systemd user timer |

`check`, `review` and `adopt` are the only verbs a UI ever needs. A caller passes
a registered plugin id and nothing else — every URL, ref, SHA and path comes from
the registry, so a front-end cannot smuggle in a command.

## How it is hardened

Fetching a repository is the moment of maximum exposure, so:

- **Nothing fetched executes.** `git init --template=` plus
  `core.hooksPath=/dev/null` kills hooks; `protocol.{ext,file}.allow=never`
  blocks command-executing transports; submodules, LFS smudge, and user/system
  git config are disabled. `.gitattributes` filter and textconv drivers are inert
  because the command half always comes from config, which is `/dev/null`.
- **The audit cannot be hijacked.** AI agent CLIs load project configuration —
  settings, **hooks**, MCP servers, memory files — from their working directory,
  and hooks are configuration, not tools, so no tool allowlist restrains them.
  A repo shipping `.claude/settings.json` achieved arbitrary code execution
  during `review` in testing. Every agent-config path recognised across all
  supported AI CLIs (see "AI triage: supported agents" above) is renamed to
  `QUARANTINED.*` before any of them see the tree — visible to the reviewer,
  inert to the runtime, and reported as a red flag on its own. For agents that
  support it, the audit additionally runs with its cwd in an empty scratch
  directory, reaching the tree only via that CLI's own directory-grant flag
  (e.g. claude's `--strict-mcp-config` plus `--add-dir`), so its own ambient
  config has nothing to auto-load in the first place; agents without an
  equivalent flag run with cwd inside the (already-quarantined) tree instead,
  which is weaker and called out in that run's report.
- **The pin tracks the ref you meant.** `git ls-remote <url> <ref>` is a
  wildmatch, not a lookup: a remote publishing `refs/heads/evil/refs/heads/main`
  also answers a query for `refs/heads/main`, and sorts first. Only an exact
  refname match is accepted.
- **Untrusted strings never reach the terminal raw.** Repository filenames,
  validator output and diffs are stripped of escape and control characters.
- **Integrity is checked, not assumed.** A content digest of the installed tree
  is recorded at install and re-verified on every `check`, along with a test for
  a reappeared `.git` directory (which would let `omarchy plugin update`
  fast-forward the plugin again).
- **The registry is locked.** Every command rewrites it whole and `review` holds
  state across a long audit, so an `flock` prevents the daily timer from erasing
  concurrent work.

## Known limits

- A plugin running in your shell can modify its own installed files or re-create
  a `.git` directory. Both are *detected* at the next `check` and reported — they
  are not prevented, and nothing is auto-reverted.
- The integrity digest covers file contents, paths, directory structure
  (including empty directories), the executable bit, and symlink targets
  (symlinks are hashed, never followed). Non-regular files — FIFOs, sockets,
  device nodes — are recorded by type and never opened, since reading a FIFO
  would block forever and wedge the daily check. Setuid/setgid/sticky bits,
  xattrs and ACLs are not covered. The digest is version-tagged so the algorithm
  can change without reporting every plugin as tampered with — but a re-baseline
  is earned, not assumed: `check` first re-verifies the installed tree using the
  algorithm that produced the stored digest, and only then writes the new one. If
  that older algorithm isn't available to verify against, the pin is flagged as
  drift and the stored digest is left alone rather than re-hashed — hashing the
  installed directory would bless whatever is sitting there, including a tree
  edited before the upgrade. Flagging it is deliberate: an unverifiable pin has to
  be visible in `summary` and the bar widget, not just in one run's exit code.
- The diff stored on disk is always complete; only the copy embedded in the
  report is capped, and the report says so when it clips. Truncating the stored
  copy would let an update pad benign changes ahead of a malicious one to push
  it out of the review surface.
- Only git-backed plugins can be enrolled; anything installed by hand needs a
  remote registered manually.
- `--force-unreviewed` exists as an escape hatch. Using it is the whole point of
  the tool, discarded.
