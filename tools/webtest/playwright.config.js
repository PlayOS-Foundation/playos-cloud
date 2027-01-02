// SPDX-License-Identifier: AGPL-3.0-only
const { defineConfig, devices } = require("@playwright/test");

/* The PlayOSUniverse BFF is started separately (locally: `go run ./cmd/web`
 * with PLAYOS_WEB_* env; in CI: the account.yml web-pages job).  Tests read
 * BFF_URL and skip when it is unset. */
module.exports = defineConfig({
  testDir: "./tests",
  timeout: 30000,
  expect: { timeout: 5000 },
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  reporter: "list",
  use: { trace: "retain-on-failure" },
  projects: [
    {
      name: "chromium",
      use: { ...devices["Desktop Chrome"] },
    },
  ],
});
