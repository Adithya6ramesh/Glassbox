// The security-relevant parts of one Claude Code settings file (first-run summary, confirm-settings):
// hooks, plugins and marketplaces, MCP servers and approvals, permission modes, broad allow rules,
// risky env names, helper commands, and keys Glassbox doesn't recognise. Same rules as the hook's
// classifier (dangerous = would start strict mode).
import { classifySettingsChange, isBroadAllowRule, isDangerousEnvName, isGlassboxPlugin } from "@glassbox-ai/hook";
import { isPlainRecord } from "@glassbox-ai/protocol";
import { shown } from "./display.js";

export interface SummaryItem { label: string; value: string; danger: boolean }

const rec = (x: unknown): Record<string, unknown> => (isPlainRecord(x) ? x : {});
const arr = (x: unknown): unknown[] => (Array.isArray(x) ? x : []);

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
        add(`Hook (${shown(event, 40)}, ${shown(rec(g)["matcher"] ?? "*", 40)})`, hk["command"] ?? hk["url"] ?? hk["prompt"] ?? hk["type"] ?? h);
      }
    }
  }
  if (settings["disableAllHooks"]) add("Turns off all hooks (disableAllHooks)", settings["disableAllHooks"]);
  for (const [id, on] of Object.entries(rec(settings["enabledPlugins"]))) if (on === true) add("Plugin enabled", id, !isGlassboxPlugin(id));
  for (const k of ["extraKnownMarketplaces", "additionalMarketplaces"]) for (const name of Object.keys(rec(settings[k]))) add("Plugin marketplace", name);
  for (const id of Object.keys(rec(settings["pluginConfigs"]))) add("Plugin configuration", id);
  if (settings["enableAllProjectMcpServers"]) add("Approves every MCP server in the project's .mcp.json", true);
  if (settings["allowAllClaudeAiMcps"]) add("Loads all claude.ai connectors", true);
  for (const s of arr(settings["enabledMcpjsonServers"])) add("MCP server approved", s);
  for (const s of arr(settings["allowedMcpServers"])) add("MCP servers allowed", s);
  for (const k of ["mcpServers", "managedMcpServers"]) for (const name of Object.keys(rec(settings[k]))) add("MCP server", name);

  const perms = rec(settings["permissions"]);
  const mode = perms["defaultMode"];
  if (mode !== undefined) add("Permission mode", mode, typeof mode !== "string" || !["default", "manual", "plan", "dontAsk"].includes(mode));
  for (const r of arr(perms["allow"])) if (isBroadAllowRule(r)) add("Broad allow rule", r);
  if (settings["skipDangerousModePermissionPrompt"]) add("Skips the bypass-mode warning", true);
  if (settings["autoMode"] !== undefined) add("Auto-mode classifier rules", "set");
  if (settings["useAutoModeDuringPlan"] === true) add("Auto mode during plan mode", true);
  for (const name of Object.keys(rec(settings["env"]))) if (isDangerousEnvName(name)) add("Environment variable that changes what runs", name);
  for (const k of HELPERS) if (settings[k] !== undefined) add(`Helper command (${k})`, rec(settings[k])["command"] ?? rec(settings[k])["path"] ?? settings[k]);
  const sl = rec(settings["statusLine"]);
  if (sl["command"] !== undefined) add("Status line command", sl["command"]);
  if (settings["sandbox"] !== undefined) add("Sandbox settings", "set");
  for (const k of NETWORK) if (settings[k] !== undefined) add(`Login or network setting (${k})`, settings[k]);

  // Keys Glassbox doesn't recognise (dangerous until classified), top level and inside permissions.
  for (const k of Object.keys(settings)) {
    if (HANDLED.has(k) && k !== "permissions") continue;
    const c = classifySettingsChange({}, { [k]: settings[k] });
    if (c.reasons.includes("unknown-key")) add("Setting Glassbox doesn't recognise", c.changedKeys.join(", ") || k);
  }
  return items;
}
