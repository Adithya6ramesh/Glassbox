// Every message the glassbox CLI shows, in one place (Phase 2 Step 3; wording for owner review).
// Rules (owner, 2026-12-02): plain English; say what happened, why, and the one command or action
// to take; no jargon, no blame; never a secret or a full path. File names arrive already shortened
// (~/… or ./…, see display.ts); values from settings files arrive masked and escaped.

const run = (cmd: string) => `Run:  ${cmd}`;

/** What each mode means, in one line (shown when the mode is changed). */
const MODE_MEANS: Record<string, string> = {
  autopilot: "risky actions are blocked instead of asked",
  balanced: "asks only before risky actions",
  strict: "asks before most changes",
};

export const messages = {
  // ── The confirmation step for commands that change protection (human.ts) ──
  noTerminal: (cmd: string) =>
    `This command has to be run by you, in your own terminal window. Claude Code, scripts and piped input can't run it, so that only a person can change Glassbox's protection.\n` +
    `Open a terminal window and run:  glassbox ${cmd}\n`,
  insideAgent: (cmd: string) =>
    `This command was started from inside Claude Code or another coding assistant, so Glassbox stopped it. Only you can change Glassbox's protection, from a separate terminal window.\n` +
    `Open a new terminal window (not Claude Code's ! command) and run:  glassbox ${cmd}\n`,
  processCheckFailed: (cmd: string) =>
    `Glassbox couldn't check what started this command, so it stopped without changing anything.\n` +
    `Open a new terminal window and run:  glassbox ${cmd}   If it happens again, run:  glassbox doctor\n`,
  codePrompt: (code: string, attempt: number) =>
    (attempt === 0 ? `To confirm, type this code and press Enter:  ${code}\n` : `That code doesn't match. Type it again:  ${code}\n`) + `> `,
  wrongCode: () => `The code didn't match, so nothing was changed. Run the command again to get a new code.\n`,

  // ── confirm-settings ──
  reviewNothing: () => `No settings changes are waiting for you. Glassbox is working normally.\n`,
  reviewIntro: (n: number) =>
    `${n === 1 ? "One of your Claude Code settings files has" : `${n} of your Claude Code settings files have`} changed in a way that could weaken your protection.\n` +
    `Until you decide, Glassbox asks you before Claude does anything other than reading files and searching.\n`,
  reviewFile: (scope: string, file: string) => `\n${scope} settings (${file})\n`,
  reviewChanged: (items: string[]) => `  What changed:\n${items.map((i) => `    ${i}\n`).join("")}`,
  reviewChangedItem: (key: string, label: string) => `${key} (${label.charAt(0).toLowerCase()}${label.slice(1)})`,
  reviewBlockedEarlier: () => `  Glassbox stopped this change while Claude Code was running, but it stayed in the file and was loaded later.\n`,
  reviewAdvice: () =>
    `\nIf you made these changes and want to keep them, confirm below.\n` +
    `If you didn't, don't confirm. ${run("glassbox restore-settings")}   (it undoes them)\n`,
  reviewConfirmed: (n: number) => `Confirmed. Glassbox now treats ${n === 1 ? "this file" : "these files"} as your normal settings and has stopped asking.\n`,
  changedWhileConfirming: (file: string) => `${file} changed while you were confirming, so Glassbox didn't save or overwrite it. Run the command again to see the latest version.\n`,
  reviewUnsafe: () => `- Glassbox's record of which settings you approved was changed by something other than Glassbox, so it couldn't be trusted. Glassbox set it aside and will check every settings file again. Nothing was approved. ${run("glassbox confirm-settings")}\n`,
  reviewUnsafeHere: () => `Glassbox's record of which settings you approved was changed by something other than Glassbox, so it couldn't be trusted. Glassbox set it aside: check every settings file below.\n`,
  reviewUnsafeStuck: () => `Glassbox's record of which settings you approved can't be trusted, and Glassbox couldn't move it aside, so it keeps asking before most actions. Delete the folder ~/.glassbox/settings, then ${run("glassbox confirm-settings").toLowerCase()}\n`,
  unapprovedIntro: () => `\nGlassbox hasn't approved these settings files yet. Check them before you confirm:\n`,

  // ── restore-settings ──
  restoreNoSnapshot: (file: string) => `Glassbox has no approved version of ${file}, so there is nothing to put back. To approve the file as it is now, ${run("glassbox confirm-settings").toLowerCase()}\n`,
  restoreSame: (file: string) => `${file} already matches the version you approved. Nothing to do.\n`,
  restoreIntro: (file: string) => `This puts back the version of ${file} you approved last. These changes will be undone:\n`,
  restoreDone: (file: string) => `Restored ${file}. Claude Code uses it straight away.\n`,
  restorePick: (first: string, list: string) =>
    `More than one settings file has changed. Run the command again with the one to restore, for example:  glassbox restore-settings ${first}\nChanged files:\n${list}`,

  // ── Settings check (install, confirm-settings) ──
  summaryIntro: () => `Please check the settings below before Glassbox starts. Glassbox will treat what you approve as normal, and ask you about later changes.\n`,
  summaryNothing: () => `  Nothing here affects your protection.\n`,
  summaryLevel: (scope: string, file: string) => `\n${scope} settings (${file})\n`,
  summaryItem: (label: string, value: string) => `  ${label}: ${value}\n`,
  summaryDangerNote: () =>
    `\nItems marked ! can run programs, let Claude act without asking, or switch protection off.\n` +
    `If you don't recognise one, don't approve. Remove it from the file first, then ${run("glassbox confirm-settings").toLowerCase()}\n`,
  summaryApproved: () => `Approved. Glassbox will compare later changes with these settings.\n`,
  summaryNotApproved: () =>
    `Not approved, so nothing was saved. While a settings file contains an item marked !, Glassbox asks you before Claude does anything other than reading files and searching.\n`,
  unreadableSettings: () => `This file isn't valid settings, so Claude Code may not use it either. Fix or remove it`,

  // ── install ──
  installPlan: () =>
    `glassbox install will:\n` +
    `  - create a private folder for Glassbox (~/.glassbox) that only you can open\n` +
    `  - add the Glassbox plugin to Claude Code, for all your projects\n` +
    `  - stop the plugin from updating by itself, so it changes only when you update it\n` +
    `  - save your current settings as approved, after you check them below\n`,
  installFolderDone: () => `- Created your private Glassbox folder.\n`,
  installPluginDone: () => `- Added the Glassbox plugin to Claude Code.\n`,
  installSettingsMoved: () => `Your Claude Code settings changed in other ways while Glassbox was installing, so Glassbox didn't approve them. To check and approve them, run:  glassbox confirm-settings\n`,
  installSettingsUnreadable: () => `Your Claude Code settings file (~/.claude/settings.json) isn't valid JSON, so Glassbox can't add itself safely. Fix the file, then ${run("glassbox install").toLowerCase()}\n`,
  installDone: () => `Glassbox is installed. It checks what Claude does in every session from now on.\n`,
  installNeedsClaude: (min: string) => `Glassbox needs Claude Code ${min} or newer, which can block an action if Glassbox's check stops working. Update Claude Code, then ${run("glassbox install").toLowerCase()}\n`,
  installFailed: () => `Claude Code couldn't add the Glassbox plugin, so the install stopped. Nothing else was changed. ${run("glassbox doctor")}\n`,
  autoUpdateOff: () => `- Turned off automatic updates for the Glassbox plugin. To update it later, run:  npm install -g @glassbox-ai/plugin\n`,
  hardenedIntro: (file: string) =>
    `An administrator can lock Glassbox on for everyone on this computer, so that no user or project setting can switch it off.\n` +
    `Glassbox never asks for administrator rights itself: you run the steps below. The settings file they install is ready at ${file}.\n\n`,
  hardenedNotes: () =>
    `\nNot included yet: the option that blocks every other plugin's automatic commands. Claude Code doesn't document whether Glassbox would keep running with it, so it will be added after it has been tested.\n` +
    `To undo, an administrator deletes the file installed in the steps above.\n`,
  hardenedTip: () => `Tip: an administrator can lock Glassbox on so that it can't be switched off. ${run("glassbox install --hardened")}\n`,

  // ── login / logout ──
  loginCode: (code: string, url: string) =>
    `To connect this computer to your Glassbox account, open this page and sign in:  ${url}\n` +
    `Then enter this code:  ${code}\n` +
    `Only confirm if the page shows this computer's name. Waiting… (press Ctrl+C to stop)\n`,
  loginDone: (name: string) => `Connected. This computer (${name}) now sends its Glassbox activity to your account.\n`,
  loginDoneAccount: (account: string, name: string) =>
    `Connected to account ${account}. This computer (${name}) now sends its Glassbox activity there.\n` +
    `If this isn't your account, run glassbox logout now.\n`,
  loginDenied: () => `The connection was turned down on the website. Nothing was changed.\n`,
  loginExpired: () => `The code expired before it was confirmed. ${run("glassbox login")}\n`,
  loginNoServer: () => `Glassbox doesn't know which server to connect to. Run:  glassbox login --server https://<your Glassbox address>\n`,
  loginUnreachable: () => `Glassbox couldn't reach the server, so nothing was changed. Check your internet connection, then ${run("glassbox login").toLowerCase()}\n`,
  loginServerError: (status: number) => `The server didn't accept the request (error ${status}), so nothing was changed. Try again later:  glassbox login\n`,
  logoutDone: (serverOk: boolean) =>
    serverOk ? `Disconnected. This computer's key was cancelled on the server and deleted here.\n`
      : `Disconnected on this computer: its key was deleted. The server couldn't be reached, so also remove this computer on the Glassbox website.\n`,
  notLoggedIn: () => `This computer isn't connected to a Glassbox account. To connect it, run:  glassbox login\n`,

  // ── mode ──
  modeUsage: () => `Choose one of: autopilot, balanced, strict. For example:  glassbox mode balanced\n`,
  modeSet: (mode: string) => `Glassbox now uses ${mode} mode: ${MODE_MEANS[mode] ?? "see glassbox status"}. It starts with Claude's next action.\n`,

  // ── allow ──
  allowNothing: () => `There's no recent action you approved, so there's nothing to remember.\n`,
  allowShow: (tool: string, what: string, project: string, when: string) => `The last action you approved: ${tool}${what ? ` ${what}` : ""}, in project ${project} (${when}).\n`,
  allowWillProject: (project: string) => `Glassbox will stop asking about actions like this in project ${project}.\n`,
  allowWillSession: () => `Glassbox will stop asking about actions like this until that Claude Code session ends.\n`,
  allowStillAsks: () => `Glassbox will still ask before the riskiest kinds of action, such as deleting many files, rewriting history or publishing.\n`,
  allowOnlyRisky: () => `That action is one of the riskiest kinds, so Glassbox will keep asking about it. Nothing was changed.\n`,
  allowSessionGone: () => `That Claude Code session has ended, so a one-session permission wouldn't do anything. To remember it for the project instead, run:  glassbox allow --last\n`,
  allowDoneProject: (project: string) => `Done. Glassbox won't ask about actions like this in project ${project} again.\n`,
  allowDoneSession: () => `Done. Glassbox won't ask about actions like this for the rest of that session.\n`,

  // ── status ──
  status: {
    mode: "Mode",
    account: "Connected to an account",
    asking: "Asking before most actions (reading and searching still work)",
    waiting: "Waiting to be sent",
    lost: "Not sent: too many were waiting, so the oldest were dropped.",
    lastSent: "Last sent",
    yes: "yes",
    yesAccount: (account: string) => `yes: ${account}`,
    no: "no",
    disconnected: "no: this computer was disconnected on the website",
    askingBecause: (n: number) => `yes: ${n} settings change${n === 1 ? " is" : "s are"} waiting for you (run  glassbox confirm-settings)`,
    askingUntrusted: "yes: Glassbox's record of your settings can't be trusted (run  glassbox confirm-settings)",
    waitingCount: (files: number, batches: number) => `${files + batches === 0 ? "nothing" : `${files} file${files === 1 ? "" : "s"} and ${batches} batch${batches === 1 ? "" : "es"}`}`,
    never: "never",
  },

  // ── doctor ──
  doctor: {
    ok: (label: string, detail: string) => `ok   ${label}: ${detail}\n`,
    bad: (label: string, detail: string) => `!!   ${label}: ${detail}\n`,
    allGood: () => `Everything looks right.\n`,
    fixThese: () => `Fix the items marked !! above.\n`,
    fixFolderDone: () => `- Made your Glassbox folder private again.\n`,
    fixTempFiles: (n: number) => `- Removed ${n} leftover file${n === 1 ? "" : "s"} from an interrupted save.\n`,
    fixNothing: () => `Nothing needed fixing.\n`,
    fixNotApproved: () => `Settings are never approved here. To check and approve them, run:  glassbox confirm-settings\n`,
    claudeLabel: "Claude Code version",
    claudeOk: (v: string) => v,
    claudeOld: (min: string) => `older than ${min}. If Glassbox's check stopped working, this version would let actions through. Update Claude Code.`,
    pluginLabel: "Glassbox plugin",
    pluginOk: "added to Claude Code and switched on",
    pluginOff: "not added, or switched off. Run:  glassbox install",
    hookLabel: "Glassbox check",
    hookOk: "ran correctly in a test",
    hookBroken: (why: string) => `didn't work when tested (${why}). While it's broken, Claude Code blocks every action, even reading files. Run:  glassbox install. To remove Glassbox instead, run:  glassbox uninstall`,
    hookWhyMissing: "its program file is missing",
    hookWhyCrash: "it stopped with an error",
    hookWhySlow: "it took too long",
    hookWhyOutput: "it gave an answer Claude Code wouldn't understand",
    nodeLabel: "Node.js",
    nodeOk: (v: string) => v,
    nodeMissing: (min: string) => `Node.js ${min} or newer wasn't found, and the Glassbox check needs it. Install Node.js, then run:  glassbox doctor`,
    folderLabel: "Private folder (~/.glassbox)",
    folderOk: "only you can open it",
    folderBad: "other people or programs can open or change it. Run:  glassbox doctor --fix",
    approvedLabel: "Approved settings",
    approvedOk: "every settings file is approved",
    approvedMissing: (n: number) => `${n} settings file${n === 1 ? " isn't" : "s aren't"} approved yet. Run:  glassbox confirm-settings`,
    reviewLabel: "Settings changes",
    reviewOk: "none waiting",
    reviewWaiting: "a change is waiting for you, so Glassbox asks before most actions (reading and searching still work). Run:  glassbox confirm-settings",
    accountLabel: "Account",
    accountConnected: "connected",
    accountNone: "not connected (optional)",
    accountRevoked: "this computer was disconnected on the website. To reconnect, run:  glassbox login",
    rulesLabel: "Rules",
    rulesBuiltIn: "built-in rules (no downloaded rules yet)",
    rulesInUse: (baseline: string, privateSeq: number | null) => `baseline ${baseline}${privateSeq === null ? "" : `, your account's rules #${privateSeq}`}`,
    rulesExpired: "expired; still in use until new rules arrive",
    rulesBroken: "a downloaded rules file was changed, replaced or rolled back on this computer, so Glassbox ignores it and uses its built-in rules. Delete baseline.json and private.json in ~/.glassbox/rules (keep state.json); Glassbox downloads them again while Claude Code is running",
    rulesLast: (text: string) => `last notice: ${text}`,
    filesLabel: "Plugin files",
    filesOk: "unchanged since they were installed",
    filesChanged: (n: number, names: string) => `${n} file${n === 1 ? "" : "s"} changed since install (${names}). Run:  glassbox install`,
  },

  // ── Rules notices (glassbox tail, doctor) ──
  rulesNotice: {
    updated: (ch: string, seq: string) => `New ${ch} rules in use${seq}`,
    "needs-newer-glassbox": (ch: string) => `New ${ch} rules need a newer Glassbox, so the current ones stay in use. Update Glassbox`,
    "revoked-key": (ch: string, _seq: string, keys: string) => `${ch} rules were signed with a revoked key (${keys}). Refused unless also signed with a current key`,
    tampered: (ch: string) => `${ch} rules failed the signature check (they may have been tampered with). Refused; the current ones stay in use`,
    invalid: (ch: string) => `${ch} rules couldn't be used. Refused; the current ones stay in use`,
    downgrade: (ch: string) => `Older ${ch} rules than the ones in use were offered. Refused`,
    expired: (ch: string, seq: string) => `The ${ch} rules in use${seq} have expired. They stay in use until new ones arrive`,
  },

  // ── Labels in the settings check (summary.ts) ──
  label: {
    autoCommand: (event: string, matcher: string) => `Command that runs automatically (${event}, for ${matcher})`,
    autoCommandAny: "Command that runs automatically",
    allAutoOff: "Switches off all automatic commands, including Glassbox",
    pluginOn: "Plugin switched on",
    pluginSource: "Place plugins are installed from",
    pluginSettings: "Plugin settings",
    allProjectServers: "Lets every tool server listed in the project connect",
    allConnectors: "Connects all claude.ai connectors",
    serverApproved: "Tool server allowed to connect",
    serversAllowed: "Tool servers allowed",
    server: "Tool server",
    permissionMode: "How Claude asks for permission",
    broadAllow: "Lets Claude do this without asking, in any form",
    skipBypassWarning: "Skips the warning before Claude may act without asking",
    autoApproveRules: "Rules for approving actions automatically",
    autoApprovePlanning: "Approves actions automatically while planning",
    runsWhat: "Setting that changes which programs run",
    helper: (key: string) => `Program Claude Code runs (${key})`,
    helperAny: "Program Claude Code runs",
    statusLine: "Program for the status line",
    sandbox: "Sandbox settings",
    network: (key: string) => `Sign-in or network setting (${key})`,
    networkAny: "Sign-in or network setting",
    allowRules: "Actions Claude may take without asking",
    permissionRules: "Permission rules",
    envVar: "Environment variable",
    envAll: "Environment variables",
    ordinary: "Setting that doesn't affect protection",
    valueHidden: "value not shown",
    unknown: "Setting Glassbox doesn't recognise",
    set: "set",
    deleted: "deleted",
  },

  uninstallDone: () => `Glassbox is removed from Claude Code, and its history of sent events is deleted. Your Glassbox folder (~/.glassbox) is still there; delete it yourself if you no longer need it.\n`,

  usage: (version: string) => `glassbox ${version}

  glassbox install                  add Glassbox to Claude Code
  glassbox install --hardened       steps for an administrator to lock Glassbox on
  glassbox confirm-settings         review settings changes and keep them
  glassbox restore-settings [file]  undo settings changes
  glassbox allow --last [--session] stop asking about the last action you approved
  glassbox status                   what Glassbox is doing on this computer
  glassbox tail                     recent activity
  glassbox doctor [--fix]           check (and fix) the installation
  glassbox mode autopilot|balanced|strict
  glassbox login | logout           connect this computer to your account, or disconnect it
  glassbox uninstall
`,
};
