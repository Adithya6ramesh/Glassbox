import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    name: "plugin",
    include: ["test/**/*.test.ts"],
    setupFiles: ["../../vitest.seed.ts"],
    testTimeout: 20_000,
  },
});
