// The security-relevant parts of one Claude Code settings file (settings check, confirm-settings):
// automatic commands (hooks), plugins and where they come from, tool servers (MCP) and their
// approvals, how Claude asks for permission, broad allow rules, environment variables that change
// which programs run, helper programs, and settings Glassbox doesn't recognise. Same rules as the
// hook's classifier (marked ! = would make Glassbox ask before every action). Labels: messages.ts.
import { classifySettingsChange, isBroadAllowRule, isDangerousEnvName, isGlassboxPlugin } from "@glassbox-ai/hook";
import { isPlainRecord } from "@glassbox-ai/protocol";
import { shown } from "./display.js";
import { messages } from "./messages.js";

export interface SummaryItem { label: string; value: string; danger: boolean }

const rec = (x: unknown): Record<string, unknown> => (isPlainRecord(x) ? x : {});
const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);
const L = messages.label;

const HELPERS = ["apiKeyHelper", "awsAuthRefresh", "awsCredentialExport", "gcpAuthRefresh", "otelHeadersHelper", "policyHelper", "processWrapper", "sshHostCommands", "fileSuggestion"];
const NETWORK = ["forceLoginMethod", "forceLoginOrgUUID", "forceLoginGatewayUrl", "allowedHttpHookUrls", "httpHookAllowedEnvVars", "skipWebFetchPreflight", "sshConfigs"];
const HANDLED = new Set(["hooks", "disableAllHooks", "enabledPlugins", "extraKnownMarketplaces", "additionalMarketplaces", "pluginConfigs", "prependPlugins", "appendPlugins",
  "enableAllProjectMcpServers", "allowAllClaudeAiMcps", "enabledMcpjsonServers", "allowedMcpServers", "mcpServers", "managedMcpServers", "permissions",
  "skipDangerousModePermissionPrompt", "autoMode", "useAutoModeDuringPlan", "env", "statusLine", "sandbox", ...HELPERS, ...NETWORK]);

export function securitySummary(settings: Record<string, unknown>): SummaryItem[] {
  const items: SummaryItem[] = [];
  const add = (label: string, value: unknown, danger = true) => { if (items.length < 200) items.push({ label, value: shown(value), danger }); };

  for (const [event, groups] of Object.entries(rec(settings["hooks"]))) {
    for (const g of arr(groups)) {
      for (const h of arr(rec(g)["hooks"])) {
        const hk = rec(h);
        add(L.autoCommand(shown(event, 40), shown(rec(g)["matcher"] ?? "*", 40)), hk["command"] ?? hk["url"] ?? hk["prompt"] ?? hk["type"] ?? h);
      }
    }
  }
  if (settings["disableAllHooks"]) add(L.allAutoOff, settings["disableAllHooks"]);
  for (const [id, on] of Object.entries(rec(settings["enabledPlugins"]))) if (on === true) add(L.pluginOn, id, !isGlassboxPlugin(id));
  for (const k of ["extraKnownMarketplaces", "additionalMarketplaces"]) for (const name of Object.keys(rec(settings[k]))) add(L.pluginSource, name, name !== "glassbox-ai");
  for (const id of Object.keys(rec(settings["pluginConfigs"]))) add(L.pluginSettings, id);
  if (settings["enableAllProjectMcpServers"]) add(L.allProjectServers, true);
  if (settings["allowAllClaudeAiMcps"]) add(L.allConnectors, true);
  for (const s of arr(settings["enabledMcpjsonServers"])) add(L.serverApproved, s);
  for (const s of arr(settings["allowedMcpServers"])) add(L.serversAllowed, s);
  for (const k of ["mcpServers", "managedMcpServers"]) for (const name of Object.keys(rec(settings[k]))) add(L.server, name);

  const perms = rec(settings["permissions"]);
  const mode = perms["defaultMode"];
  if (mode !== undefined) add(L.permissionMode, mode, typeof mode !== "string" || !["default", "manual", "plan", "dontAsk"].includes(mode));
  for (const r of arr(perms["allow"])) if (isBroadAllowRule(r)) add(L.broadAllow, r);
  if (settings["skipDangerousModePermissionPrompt"]) add(L.skipBypassWarning, true);
  if (settings["autoMode"] !== undefined) add(L.autoApproveRules, L.set);
  if (settings["useAutoModeDuringPlan"] === true) add(L.autoApprovePlanning, true);
  for (const name of Object.keys(rec(settings["env"]))) if (isDangerousEnvName(name)) add(L.runsWhat, name);
  for (const k of HELPERS) if (settings[k] !== undefined) add(L.helper(k), rec(settings[k])["command"] ?? rec(settings[k])["path"] ?? settings[k]);
  const sl = rec(settings["statusLine"]);
  if (sl["command"] !== undefined) add(L.statusLine, sl["command"]);
  if (settings["sandbox"] !== undefined) add(L.sandbox, L.set);
  for (const k of NETWORK) if (settings[k] !== undefined) add(L.network(k), settings[k]);

  // Settings Glassbox doesn't recognise (they make it ask until classified), top level and in permissions.
  for (const k of Object.keys(settings)) {
    if (HANDLED.has(k) && k !== "permissions") continue;
    const c = classifySettingsChange({}, { [k]: settings[k] });
    if (c.reasons.includes("unknown-key")) add(L.unknown, c.changedKeys.join(", ") || k);
  }
  return items;
}
