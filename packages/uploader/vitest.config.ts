import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    name: "uploader",
    include: ["test/**/*.test.ts"],
    setupFiles: ["../../vitest.seed.ts"],
    testTimeout: 20_000,
  },
});
