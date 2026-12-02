// Reading this process's ancestors for the second lock (human.ts). Any failure returns null, and
// the lock then refuses (fail closed).
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { ancestorsOf, type ProcessInfo } from "./human.js";

function linuxTable(): Map<number, ProcessInfo> {
  const table = new Map<number, ProcessInfo>();
  for (const d of fs.readdirSync("/proc")) {
    if (!/^\d+$/.test(d)) continue;
    try {
      const stat = fs.readFileSync(`/proc/${d}/stat`, "utf8");
      // pid (comm) state ppid …; comm may contain spaces and parentheses: take the last ')'.
      const close = stat.lastIndexOf(")");
      const name = stat.slice(stat.indexOf("(") + 1, close);
      const ppid = Number(stat.slice(close + 2).split(" ")[1]);
      const cmdline = fs.readFileSync(`/proc/${d}/cmdline`, "utf8").split("\u0000").join(" ").trim();
      table.set(Number(d), { pid: Number(d), ppid, name, cmdline });
    } catch {
      // the process exited meanwhile
    }
  }
  return table;
}

function psTable(): Map<number, ProcessInfo> {
  const out = execFileSync("/bin/ps", ["-A", "-ww", "-o", "pid=,ppid=,comm=,args="], { encoding: "utf8", timeout: 10_000, maxBuffer: 32 * 1024 * 1024 });
  const table = new Map<number, ProcessInfo>();
  for (const line of out.split("\n")) {
    const m = /^\s*(\d+)\s+(\d+)\s+(\S+)\s*(.*)$/.exec(line);
    if (!m) continue;
    table.set(Number(m[1]), { pid: Number(m[1]), ppid: Number(m[2]), name: path.basename(m[3] as string), cmdline: m[4] ?? "" });
  }
  return table;
}

function windowsTable(): Map<number, ProcessInfo> {
  const ps = path.join(process.env["SystemRoot"] ?? "C:\\Windows", "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
  const script = "Get-CimInstance Win32_Process | ForEach-Object { [string]$_.ProcessId + \"`t\" + [string]$_.ParentProcessId + \"`t\" + $_.Name + \"`t\" + ($_.CommandLine -replace \"[`r`n`t]\", ' ') }";
  const out = execFileSync(ps, ["-NoProfile", "-NonInteractive", "-Command", script], { encoding: "utf8", timeout: 30_000, maxBuffer: 64 * 1024 * 1024, windowsHide: true });
  const table = new Map<number, ProcessInfo>();
  for (const line of out.split(/\r?\n/)) {
    const [pid, ppid, name, cmdline] = line.split("\t");
    if (!pid || !/^\d+$/.test(pid)) continue;
    table.set(Number(pid), { pid: Number(pid), ppid: Number(ppid), name: name ?? "", cmdline: cmdline ?? "" });
  }
  return table;
}

/** This process's ancestors, nearest first; null if the process table can't be read. */
export function readAncestors(pid: number = process.pid, platform: NodeJS.Platform = process.platform): ProcessInfo[] | null {
  try {
    const table = platform === "linux" ? linuxTable() : platform === "win32" ? windowsTable() : psTable();
    if (!table.has(pid)) return null;
    return ancestorsOf(pid, table);
  } catch {
    return null;
  }
}
