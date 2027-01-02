// SPDX-License-Identifier: AGPL-3.0-only
/* BFF page smoke + axe for the PlayOSUniverse auth pages (Sprint 144).
 * Runs against a locally started cmd/web (BFF_URL); skips when unset. */
const { test, expect } = require("@playwright/test");
const AxeBuilder = require("@axe-core/playwright").default;

const BFF_URL = (process.env.BFF_URL || "").replace(/\/+$/, "");

async function isolate(context, baseUrl) {
  await context.route("**/*", (route) =>
    route.request().url().startsWith(baseUrl) ? route.continue() : route.abort()
  );
}

async function audit(page, label) {
  const results = await new AxeBuilder({ page })
    .withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa", "wcag22aa"])
    .analyze();
  const serious = results.violations.filter(
    (v) => v.impact === "serious" || v.impact === "critical"
  );
  const summary = results.violations.map(
    (v) => `${v.impact || "unknown"} ${v.id}: ${v.nodes.length} node(s)`
  );
  if (summary.length) {
    console.log("axe findings:", summary.join("; "));
  }
  expect(
    serious.map(
      (v) => `${v.id} (${v.impact}): ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`
    ),
    `serious/critical axe violations on ${label}`
  ).toEqual([]);
}

test.describe("BFF auth pages", () => {
  test.skip(!BFF_URL, "BFF_URL is not set (start cmd/web and pass BFF_URL=http://127.0.0.1:18080)");

  test("/activate renders the signed-out device-link form", async ({ page, context }) => {
    await isolate(context, BFF_URL);
    await page.goto(BFF_URL + "/activate");
    await expect(page.locator("h1")).toHaveCount(1);
    await expect(page.locator("form")).toBeVisible();
    await audit(page, "/activate");
  });

  test("/publisher renders the signed-out apply card", async ({ page, context }) => {
    await isolate(context, BFF_URL);
    // The BFF serves the Foundation publish.html; locally the page is served
    // from BFF_URL rather than https://auth.playos.dev, so point the public
    // origin at the local BFF to skip its cross-host forward guard.
    await page.route("**/assets/config.js*", (route) =>
      route.fulfill({
        status: 200,
        contentType: "text/javascript; charset=utf-8",
        body: `window.PLAYOS_PUBLIC_ORIGIN = ${JSON.stringify(BFF_URL)};\n`,
      })
    );
    await page.goto(BFF_URL + "/publisher");
    await expect(page.locator("h1")).toHaveCount(1);
    await expect(page.getByText("Sign in to apply")).toBeVisible();
    await audit(page, "/publisher");
  });
});
