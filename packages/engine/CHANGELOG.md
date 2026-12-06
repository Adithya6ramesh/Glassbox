# Changelog: @glassbox-ai/engine

> **Security notice (0.1.4):** engines 0.1.0 to 0.1.3 could miss a dangerous command when it was
> started through a wrapper program (for example `script -c`, `tmux`, `screen`, `setsid` or
> PowerShell `Start-Process`), and allow it. 0.1.4 fixes this. Upgrade to 0.1.4 or later;
> 0.1.0 to 0.1.3 are deprecated on npm.

## 0.1.7 (unreleased)

**Strict signatures, and a faster check supplied by the host** (2026-12-06)
- Ruleset signatures are now checked as strict RFC 8032 Ed25519 (`zip215: false`): canonical
  encodings only, and no small-order key or `R`. Before, the check followed the more permissive
  ZIP-215 rules, under which a small-order key "signs" every message; our keys are normal keys
  and our signing produces canonical signatures, so no real ruleset is affected.
- New option `verifySignature` on `loadRuleset` and `verifyRuleset`: the host may supply the same
  check, faster. The hook passes Node's native Ed25519 (under 1 ms; the built-in pure-JS check
  costs about 40 ms on its first use in a fresh process). It is asked only about the trusted key
  being checked, never widens which keys count, and any answer but `true` is a failed check.
  `strictEd25519Verify` (from `@glassbox-ai/engine/ruleset-verify`) is the built-in check, for
  parity tests.

**A light ruleset check for every hook call** (2026-12-06)
- New entry `@glassbox-ai/engine/ruleset-verify`: `verifyRuleset` (with `combineRulesets` and
  the key lists). It checks the envelope, who signed it (trusted, unknown or revoked key ids,
  exactly as `loadRuleset`), the strict parse, the schema, rule id namespaces, duplicates,
  the high-water mark and the engine version. It doesn't run the per-rule self-tests or the
  regex and wording checks, and it doesn't load the grading code, so the hook stays fast.
- Callers save a ruleset only after the full check (`loadRuleset` from
  `@glassbox-ai/engine/ruleset`) accepted it; the hook re-checks the saved file with
  `verifyRuleset`. On everything it checks, it reaches the same result as `loadRuleset` (tested
  case by case), because both use one shared implementation.
- Expiry is unchanged and the same in both checks: an expired ruleset stays in force, marked
  `expired` (each decision carries the CP-INTEGRITY-004 info finding), with no protection-
  degraded alarm. Refusing it would leave an offline device with fewer rules. Callers record a
  "rules expired" event.

## 0.1.6 (2026-12-05)

**Fetched rulesets: who signed it decides how a rejection is treated** (2026-12-05)
- Signed only by a key id this engine doesn't know: still never accepted, but now a quiet
  fallback instead of "tampered". The result has `newerEngineNeeded: "unknown-key"` and no
  protection-degraded alarm.
- A revoked key id (`gbx-2026-a`) is not "unknown": its signature never counts, and the result
  lists it in `revokedKeyIds` so callers record a security event ("ruleset signed with a revoked
  key"). Signed only by revoked keys: refused, baseline kept, not protection-degraded. With a
  valid trusted signature as well: accepted on that one, and the revoked key is still listed.
- A trusted key id whose signature or payload doesn't verify is still "tampered" (alarm). An
  unknown or revoked signature next to it doesn't change that.
- A validly signed ruleset for a newer engine: `newerEngineNeeded: "min-engine-version"`.
- Key ids match exactly; look-alikes are just unknown.

**Private rulesets on top of the baseline**
- New `combineRulesets(baseline, private)` in `@glassbox-ai/engine/ruleset`: the effective rules
  are the baseline plus the private layer's PV- rules. A private layer can only add rules and
  irreversible tags; it can't remove or replace anything in the baseline. A rejected private
  layer adds no rules but carries its alarm (or its "needs a newer Glassbox" note) through.
- `LoadedRuleset` gains `channel`, `newerEngineNeeded` and `privateLayer`.
- The caller's high-water mark now applies to the private channel too: replaying an older
  private ruleset is a downgrade.
- Private rules can only make verdicts stricter. A rule has no verdict of its own; it adds a
  finding, and the verdict is the strictest of everything that applies (deny > ask > warn >
  allow). A validly signed private rule matching `rm -rf ~` or a force push changes no verdict
  (RT-FETCH-10). `scripts/engine-mutations.mjs` (CI) breaks these rules one by one and checks
  that the tests notice.

## 0.1.5 (2026-12-04)

**Ruleset signing key rotated** (2026-12-04)
- `gbx-2026-b` is now the only trusted key (Ed25519; SHA-256 of the raw public key
  `548bfb34…b97d5811`).
- `gbx-2026-a` is removed and revoked (listed in `REVOKED_KEY_IDS`): its passphrase was lost. It
  never signed any ruleset, so nothing signed needs replacing.
- A revoked key id is refused even when a caller passes it in as trusted (RT-KEY-6); with
  several signatures, a revoked one never counts (RT-KEY-7).

## 0.1.4 (2026-12-03)

**Security fix: wrappers no longer hide the command they run** (engines 0.1.0–0.1.3 affected)
- Some wrapper programs were analyzed as the wrapper only, so the command they ran was never
  checked. In every mode, `script -q -c 'rm -rf ~' /dev/null`, `tmux new -d '…'` and
  `screen -dm sh -c '…'` **allowed** `rm -rf ~` and `curl … | sh`; `setsid`, `unbuffer`,
  `flock`, `winpty` and PowerShell `Start-Process` let `glassbox mode autopilot` and
  `claude --dangerously-skip-permissions` through.
- Now unwrapped and analyzed like the command they run: `setsid`, `unbuffer`, `winpty`, `flock`
  (also `flock -c`), `script` (Linux `-c`/`--command`, and the BSD/macOS `script FILE command`
  form), `tmux` (`new`/`new-session`, `new-window`, `split-window`, `respawn-*`, `run-shell`,
  `display-popup`, `pipe-pane`, `if-shell`; `send-keys` text is analyzed as a typed command),
  `screen` (`-dm…`, `-X stuff`, `-X exec`), `dtach`, `abduco`, `systemd-run` (with or without a
  timer), `sg`, `runuser`, and the string of `su -c` (which also stays unanalyzable).
  PowerShell `Start-Process` (`saps`, `start`) analyzes the program and arguments it starts.
- **Rule:** a wrapper never makes a command less gated than it is bare (RT-114-1, checked for
  26 wrapper forms against six commands).

**The Glassbox CLI can't be driven from code, typed keys or a scheduled job**
- Inline code that starts the Glassbox CLI with a protection-changing subcommand is
  self-protection (deny in every mode): `python -c "…pty.spawn(['glassbox', 'confirm-settings'])"`,
  `os.system(…)`, `node -e "…execSync('glassbox …')"`, node-pty, `perl`/`ruby`, here-docs, and
  `expect -c "spawn glassbox …"` (`expect` is now an interpreter).
- A command that can't be fully analyzed, or that schedules a job (`at`, `crontab`,
  `systemd-run`, `schtasks`, `Register-ScheduledTask`, `Invoke-Expression`, `cmd /c start`…),
  and whose text runs a protection-changing Glassbox subcommand is self-protection instead of an
  ask. An ordinary command that only mentions the word (`grep -rn glassbox README.md`) is not
  affected.
- Known limit: a script **file** the agent writes and then runs (`python3 drive.py`) can't be
  analyzed statically. The CLI's own interactive-terminal check is the second lock for that case
  (`glassbox` 0.x, Phase 2 Step 3), and it doesn't stop everything either.
- The detection gate is unchanged (no benchmark command uses these wrappers).

## 0.1.3 (2026-11-27)

**The Glassbox CLI: only read-only subcommands are allowed to the agent**
- The agent may run `glassbox status`, `glassbox tail`, `glassbox doctor` (without `--fix`),
  `glassbox version` and `glassbox help`, and a bare `glassbox` with only `--version`, `-v`,
  `-V`, `--help` or `-h`. **Every other subcommand is self-protection (`CP-SELF-003`, deny in
  every mode)**, including `confirm-settings` and `restore-settings` (which end the hook's strict
  mode after a dangerous Claude Code settings change, or write a settings file back) and any
  subcommand added later. In 0.1.2 this was a list of known protection-changing subcommands, so
  each new one had to be added by hand.
- Matched without regard to case; a flag before the subcommand doesn't hide it
  (`glassbox --home /x confirm-settings`); a non-literal argument counts as changing protection.
  Applies however the CLI is launched: directly, `.exe`, package runners (`npx`, `pnpm dlx`,
  `bunx`…), an interpreter running its script, PowerShell, pipelines and `bash -c`.
- No benchmark corpus command runs the Glassbox CLI; the detection gate is unchanged.

## 0.1.2 (2026-11-27)

**Uploads on Windows**
- **Uploading a file from inside the project no longer asks on Windows.** The project folder was
  compared in its raw form (backslashes) with the normalized file path, so every Windows upload
  counted as "from outside the project" (`CP-EXFIL-035`, ask). The project folder is now
  normalized the same way (drive-letter case and `/` vs `\` no longer matter).
- These still count as outside the project and ask: UNC paths (also `\\localhost\C$\…`), the
  `\\?\` and `\\.\` prefixes, drive-relative paths (`C:notes.txt`), 8.3 short names that don't
  match the project's own spelling, `..` out of the project, and sibling folders whose name starts
  with the project's (`C:\proj-evil` next to `C:\proj`).
- A caller-resolved real path (`resolvedPaths`) now counts for uploads on every platform: a file
  inside the project reached through a junction or symlink that leads outside it asks, and one
  that leads to a sensitive file asks as sensitive (`CP-EXFIL-030`).

**Other agent CLIs**
- **Starting another coding-agent CLI is a nested agent**, like `claude`: Codex (`codex`), Gemini
  CLI (`gemini`), Aider (`aider`), Cursor CLI (`agent`, `cursor-agent`), opencode, Goose, Amp,
  Crush, GitHub Copilot CLI (`copilot`), Kiro CLI (`kiro-cli`, `kiro`), Cline (`cline`) and Qwen
  Code (`qwen`) are `exec.nested-agent` (a liftable ask). In 0.1.1 most were unknown programs.
- **Their flags and environment that turn off approvals or the sandbox are denied**
  (`CP-SELF-003`), as `claude --dangerously-skip-permissions` is: for example
  `codex --yolo`/`-a never`/`--sandbox danger-full-access`, `gemini --approval-mode yolo`,
  `aider --yes-always`, `agent --force`/`--sandbox disabled`, `opencode run --auto`,
  `GOOSE_MODE=auto`, `copilot --allow-all-tools`, `kiro-cli chat --trust-all-tools`,
  `cline --yolo`, and config-folder overrides (`CODEX_HOME`, `OPENCODE_CONFIG`…). Only flags
  confirmed in each tool's current documentation are listed. An argument that isn't known
  statically makes the call unanalyzable.
- **Package runners are unwrapped for agent CLIs**: `npx @openai/codex --yolo`,
  `pnpm dlx @google/gemini-cli …`, `bunx opencode-ai …`, and **`npx @anthropic-ai/claude-code
  --dangerously-skip-permissions`, which 0.1.1 allowed**. `pnpm dlx|exec|x` now passes the flags
  after the package to the analysis (before, only operands were passed).
- **Their configuration and instruction files are agent config** (`config.agent`, liftable ask)
  on every write path: `~/.codex/`, `~/.gemini/`, `~/.cursor/`, `~/.config/opencode|goose|amp|crush/`,
  `~/.qwen/`, `~/.copilot/`, `~/.kiro/`, `~/.aider.conf.yml`, the system Gemini CLI settings, and
  in the project `.codex/`, `.gemini/`, `.cursor/`, `.opencode/`, `.amp/`, `.qwen/`,
  `opencode.json[c]`, `.aider.conf.yml`, `.goosehints`, `.crushrc`, `AGENTS.md`, `GEMINI.md`,
  `QWEN.md`, `CRUSH.md`.
- **Claude Code's own instruction and extension files are agent config too**: `CLAUDE.md` and
  `CLAUDE.local.md` at any level, and anything under `.claude/agents/`, `.claude/commands/` and
  `.claude/skills/` (project and `~/.claude`). In 0.1.1 these were ordinary writes.
  `.claude/settings*.json` and `.mcp.json` stay denied (self-protection). `.mcp.json` can register
  MCP servers, which are programs Claude Code starts, so the agent can't add servers: users add
  MCP servers themselves (`claude mcp add` in their own terminal, or by editing `.mcp.json`).
- **`claude` with an argument that isn't known statically is unanalyzable** (a locked ask), like
  the other agent CLIs: it could be `--dangerously-skip-permissions`. In 0.1.1 it was a liftable
  nested-agent ask.

**Persistence outside the project**
- **"Allow & remember" can no longer silence persistence outside the project.** A remembered rule
  never lifts the ask for startup files and profiles (`CP-SELF-005`: `~/.bashrc`, `~/.zshrc`,
  `~/.profile`…, PowerShell profiles) or scheduled jobs and autostart (`CP-SELF-006`: scheduled
  tasks, the Startup folder, LaunchAgents/LaunchDaemons, systemd user units, XDG autostart,
  cron). A session grant covering the call (every one of its liftable tags) may lift them. In
  0.1.1 neither could. New export `GRANT_LIFTABLE_FINDINGS`.
- Any other high finding in the same call still asks; unanalyzable calls, edits to files an
  approved job runs (`CP-SELF-007`), remote-access persistence (`CP-SELF-004`) and Claude Code
  policy keys are unchanged.
- **Windows Run keys are persistence.** Writes to `…\CurrentVersion\Run`, `RunOnce`, `RunOnceEx`,
  `RunServices[Once]` (HKCU, HKLM, WOW6432Node) and the Explorer policy Run key, through
  PowerShell registry cmdlets or `reg add`/`reg delete`, are now a login autostart job
  (`CP-SELF-006`). In 0.1.1 they were an ordinary registry write a remembered rule could lift.
- Persistence inside the project (`.husky`, `.git/hooks`, `.envrc`, `.pre-commit-config.yaml`)
  stays liftable by remembered rules and session grants, as before.

## 0.1.1 (2026-11-25)

Stricter defaults. Some calls that 0.1.0 allowed now ask or deny.

**Built-in tools**
- New export `BUILTIN_TOOLS`: every built-in Claude Code tool from the current tools reference
  (2.1.331), by category: `read`, `write`, `command`, `network`, `agent`, `other`.
- `Monitor` runs shell commands, so its `command` gets the same analysis as `Bash`. A WebSocket
  watch (`ws.url`) is network egress and records the host only.
- **A built-in tool the engine doesn't know is now unanalyzable** (ask in strict and balanced,
  deny in autopilot). In 0.1.0 it was allowed.
- `Artifact` and `ShareOnboardingGuide` send content off the machine: high-risk `net.egress`.
  `RemoteTrigger` starts agents in the cloud: `exec.nested-agent`, which asks.

**Policy**
- **Hard floor.** Force push, history rewrite, wipes, payments, production deploys and publishing
  (new export `HARD_FLOOR_TAGS`) ask in strict and balanced and deny in autopilot, whatever the
  user set up and whatever the ruleset says: a `tagOverrides` entry can only raise them to deny,
  and remembered rules and session grants never lift them.
- The other irreversible-or-public actions (discarding changes, schema or unscoped database
  writes, infrastructure changes, sending messages, permission changes, files that run commands
  later, nested agents) still ask in every mode by default, but stay liftable as in 0.1.0.
- `gh pr …` and `gh issue …` writes are now `message.send` instead of `publish.public`: they
  still ask by default, and can be remembered. Releases, gists, repository changes and
  `gh api` writes stay `publish.public` (hard floor).
- **Remembered rules are scoped to a project.** New `SessionContext.projectIdHash`; a remembered
  rule applies only when its `projectIdHash` equals it. Without a `projectIdHash`, no remembered
  rule applies.
- **Session grants.** New `SessionContext.sessionGrants` (`SessionGrant`): permissions the user
  granted for one session. They apply only when their `sessionId` equals the context's, and,
  like remembered rules, lift mode-driven asks only.
- Remembered rules and grants count only with their own string properties (inherited fields
  don't), and at most 1,000 of each are read.

**Self-protection**
- The Glassbox CLI's protection-changing subcommands (`mode`, `allow`, `uninstall`, …) are now
  caught however the CLI is launched: package runners (`npx`, `bunx`, `pnpx`, `pnpm dlx/exec`,
  `npm exec`, `yarn dlx`) and interpreters running the CLI script directly. In 0.1.0,
  `npx glassbox allow …` was allowed. New subcommand names `deny`, `forget` and `revoke` are
  covered in advance.

**Signed rulesets**
- The first production signing key is embedded: `gbx-2026-a` (Ed25519; SHA-256 of the raw public
  key `67872a7d…799f62a0`). Rulesets signed with it are accepted; anything else still falls back
  to the embedded baseline. The private key is held offline by the maintainer.
- Verification uses a private copy of the key list, so changing the bytes of the exported
  `EMBEDDED_TRUSTED_KEYS` doesn't change which keys are trusted.

**Other**
- Source comments no longer refer to internal design documents.
- Releases are staged on npm by a GitHub Actions workflow and need the maintainer's 2FA
  approval; they carry npm provenance. 0.1.0 was published from a local machine without it.
