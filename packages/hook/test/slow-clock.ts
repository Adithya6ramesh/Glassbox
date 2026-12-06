// Shared by slow-machine.test.ts (deterministic checks, gating) and slow-machine.compare.ts (the
// timing comparison, its own non-gating CI job): a clock that runs N times faster than real time.
import { vi } from "vitest";

export function slowClock(factor: number): void {
  const real = performance.now.bind(performance);
  const t0 = real();
  vi.spyOn(performance, "now").mockImplementation(() => t0 + (real() - t0) * factor);
}

export const decision = (stdout: string) => (stdout ? (JSON.parse(stdout) as { hookSpecificOutput?: { permissionDecision?: string } }).hookSpecificOutput?.permissionDecision ?? "none" : "none");
