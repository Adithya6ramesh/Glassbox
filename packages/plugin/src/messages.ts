// Every message the glassbox CLI shows, in one place (DRAFT wording, Phase 2 Step 3, for the
// owner's approval). Plain words; one idea per sentence; say what happens and what to do next.
// Anything taken from a settings file is escaped before it gets here (see display.ts).

export const messages = {
  // ── The second lock (human.ts) ──
  noTerminal: (cmd: string) =>
    `glassbox ${cmd} has to be run by you, in a terminal window.\n` +
    `It can't be run by Claude Code, from a script, or with its input piped from a file.\n` +
    `Open a terminal and run:  glassbox ${cmd}\n`,
  insideAgent: (cmd: string) =>
    `glassbox ${cmd} was started from inside Claude Code (or another coding agent).\n` +
    `It has to be run by you in a separate terminal window, not by the agent and not with Claude Code's ! command.\n` +
    `Open a new terminal window and run:  glassbox ${cmd}\n`,
  processCheckFailed: (cmd: string) =>
    `Glassbox couldn't check what started glassbox ${cmd}, so it stopped without changing anything.\n` +
    `Run it from a normal terminal window. If this keeps happening, run:  glassbox doctor\n`,
  codePrompt: (code: string, attempt: number) =>
    (attempt === 0 ? `To confirm, type this code and press Enter:  ${code}\n` : `That doesn't match. Type the code again:  ${code}\n`) + `> `,
  wrongCode: () => `The code didn't match, so nothing was changed.\n`,

  // ── confirm-settings ──
  reviewNothing: () => `No settings changes are waiting for your review. Glassbox isn't in strict mode.\n`,
  reviewIntro: (n: number) =>
    `${n === 1 ? "A Claude Code settings file has" : `${n} Claude Code settings files have`} changed in a way that needs your review.\n` +
    `Until you decide, Glassbox asks you before every action that isn't read-only.\n`,
  reviewFile: (scope: string, file: string) => `\n${scope} settings: ${file}\n`,
  reviewChanged: (keys: string) => `  Changed: ${keys}\n`,
  reviewBlockedEarlier: () => `  Glassbox blocked this change while a session was running. It is loaded now.\n`,
  reviewAdvice: () =>
    `\nIf you made these changes yourself and want to keep them, confirm them now.\n` +
    `If you didn't make them, don't confirm. Instead run  glassbox restore-settings  to put back the version you approved last.\n`,
  reviewConfirmed: (n: number) => `Confirmed. Glassbox saved ${n === 1 ? "this file" : "these files"} as approved and stopped asking about ${n === 1 ? "it" : "them"}.\n`,
  changedWhileConfirming: (file: string) => `${file} changed while you were confirming, so it was not approved or overwritten. Run the command again to see the new version.
`,
  reviewUnsafe: () => `Glassbox's own record of pending reviews can't be trusted (it was changed by someone else). Run  glassbox doctor --fix  first.\n`,

  // ── restore-settings ──
  restoreNoSnapshot: (file: string) => `There's no approved version of ${file} to put back.\n`,
  restoreSame: (file: string) => `${file} already matches the version you approved. Nothing to do.\n`,
  restoreIntro: (file: string) => `This puts back the last version of ${file} that you approved.\nThese changes will be undone:\n`,
  restoreDone: (file: string) => `Restored ${file}. Claude Code picks up the change straight away.\n`,
  restorePick: (files: string) => `More than one settings file differs from its approved version. Say which one:\n${files}`,

  // ── First-run security summary (install, doctor) ──
  summaryIntro: () =>
    `Before Glassbox starts, check the security-relevant parts of your Claude Code settings.\n` +
    `What you approve now becomes your normal settings. Glassbox will ask you about later changes.\n`,
  summaryNothing: () => `Nothing security-relevant was found in your settings.\n`,
  summaryLevel: (scope: string, file: string) => `\n${scope} settings: ${file}\n`,
  summaryItem: (label: string, value: string) => `  ${label}: ${value}\n`,
  summaryDangerNote: () =>
    `\nItems marked ! can run commands, change what Claude is allowed to do, or turn protection off.\n` +
    `If you don't recognise one, don't approve: remove it from the file first, then run  glassbox doctor  again.\n`,
  summaryApproved: () => `Approved. Glassbox will check later changes to these settings against this version.\n`,
  summaryNotApproved: () =>
    `Not approved. Until you approve your settings, Glassbox asks you before every action that isn't read-only\n` +
    `whenever a settings file holds one of the items marked !.\n`,

  // ── install ──
  installPlan: (dir: string) =>
    `glassbox install will:\n` +
    `  - create ~/.glassbox, readable only by you\n` +
    `  - install the Glassbox plugin for Claude Code from ${dir}, for all your projects\n` +
    `  - turn off automatic updates for it (it updates only when you choose)\n` +
    `  - save your current settings as approved, after you check them below\n`,
  installSettingsMoved: () => `Your user settings changed in other ways during install, so they weren't approved. Run  glassbox doctor --fix  to check and approve them.\n`,
  installStep: (text: string) => `- ${text}\n`,
  installDone: () => `Glassbox is installed. It checks every Claude Code session from now on.\n`,
  installNeedsClaude: (min: string) => `Glassbox needs Claude Code ${min} or later. Update Claude Code, then run glassbox install again.\n`,
  installFailed: (what: string) => `Install stopped: ${what}. Nothing else was changed.\n`,
  autoUpdateOff: () => `Turned off automatic updates for the Glassbox plugin. Update it only on purpose, with  npm install -g @glassbox-ai/plugin.\n`,
  hardenedIntro: (file: string) =>
    `Hardened install: an administrator locks Glassbox on for this computer with Claude Code's managed settings.\n` +
    `Glassbox never asks for administrator rights itself. The settings file is ready at:\n  ${file}\n` +
    `It turns the Glassbox plugin on so that no user or project setting can turn it off, loads it from a folder only an administrator can change, and keeps automatic updates off.\n\n`,
  hardenedNotes: () =>
    `\nNot included yet: allowManagedHooksOnly (it would also block other hooks). Claude Code's documentation doesn't say whether it still runs\n` +
    `the hooks of a plugin turned on by managed settings, so Glassbox adds it only after that has been checked on a real machine.\n` +
    `To undo: delete the managed settings file shown above, as administrator.\n`,
  hardenedTip: () => `Tip: for stronger protection, an administrator can lock Glassbox on with managed settings. Run:  glassbox install --hardened\n`,

  // ── login / logout ──
  loginCode: (code: string, url: string) =>
    `To connect this computer, open this page in your browser and sign in:\n  ${url}\n` +
    `Then type this code on the page:  ${code}\n` +
    `Check that the page shows this computer's name before you confirm. Waiting… (Ctrl+C to stop)\n`,
  loginDone: (name: string) => `Connected. This computer (${name}) now sends its Glassbox activity to your account.\n`,
  loginDenied: () => `The connection was refused on the website. Nothing was changed.\n`,
  loginExpired: () => `The code expired before it was confirmed. Run  glassbox login  to try again.\n`,
  loginFailed: (why: string) => `Couldn't connect: ${why}. Nothing was changed.\n`,
  logoutDone: (serverOk: boolean) =>
    serverOk ? `Disconnected. This computer's key was revoked and deleted.\n`
      : `Disconnected here: the key was deleted from this computer. The server couldn't be reached, so also remove this computer on the website.\n`,
  notLoggedIn: () => `This computer isn't connected. Run  glassbox login  to connect it.\n`,

  // ── mode ──
  modeUsage: () => `Usage: glassbox mode autopilot|balanced|strict\n`,
  uninstallDone: (home: string) =>
    `Glassbox is uninstalled. Its own data is still in ${home}.\n` +
    `To remove that too, delete the folder yourself.\n`,
  modeSet: (mode: string) => `Mode set to ${mode}. It applies from the next action in every session.\n`,
};
