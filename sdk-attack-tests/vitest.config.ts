// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Noogenesis Research

import { defineConfig } from "vitest/config";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";

const here = fileURLToPath(new URL(".", import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      // Resolve the workspace package directly to SDK source so attack tests run without a build step.
      "anamnesis-sdk": resolve(here, "../sdk-ts/src/index.ts"),
    },
  },
  test: {
    include: ["test_*.test.ts"],
    // Disable parallel file execution so NonceGuard (module-scoped default) state is easier to
    // reason about across tests; each test uses its own explicit NonceGuard anyway.
    fileParallelism: false,
  },
});
