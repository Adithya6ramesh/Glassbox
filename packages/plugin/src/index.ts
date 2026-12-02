// @glassbox-ai/plugin: the glassbox CLI's library surface (the entry point is cli.ts).
export { ancestorsOf, confirmHuman, isAgentProcess, type HumanCheckEnv, type HumanResult, type ProcessInfo } from "./human.js";
export { messages } from "./messages.js";
export { checkOwnerOnly, currentUserSid, makeOwnerOnly, type AclReport } from "./acl.js";
export * from "./commands.js";
export { readAncestors } from "./process-tree.js";
export { confirmSettingsCommand, firstRunSummary, restoreSettingsCommand, settingsDiff, type CliCtx } from "./settings-commands.js";
export { securitySummary, type SummaryItem } from "./summary.js";
