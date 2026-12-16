import { expect, test } from "@playwright/test";

test("navigate, filter and inspect device-specific telemetry", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: "Needs Attention" })).toBeVisible();
  await page.keyboard.press("Control+k");
  await page.getByPlaceholder(/Search devices/).fill("C02");
  await page.keyboard.press("Enter");
  await expect(page).toHaveURL(/devices\/c02$/);
  await expect(page.getByRole("button", { name: "Copy SSH Command" })).toBeVisible();
  await expect(page.locator(".network strong").first()).toHaveText("10.0.0.2");
  await page.keyboard.press("Shift+?");
  await expect(page.getByRole("dialog")).toContainText("Keyboard Shortcuts");
  await page.keyboard.press("Escape");
  await page
    .getByRole("navigation", { name: "Navigation", exact: true })
    .getByText("Devices")
    .click();
  await page.getByLabel("Filter devices").fill("Pixel");
  await page.getByRole("link", { name: /John's Pixel/ }).click();
  await expect(page.getByRole("navigation", { name: "Device tabs" })).not.toContainText(
    "Containers"
  );
  await page.getByRole("link", { name: "Permissions" }).click();
  await expect(page.getByRole("switch", { name: "Location" })).not.toBeChecked();
  await expect(page.getByRole("switch", { name: "Call Logs" })).toBeDisabled();
  await page.goto("/devices/gateway/host-entries");
  await page.getByRole("button", { name: "Add Host Entry" }).click();
  await page.getByLabel("Hostname").fill("lab-test.home");
  await page.getByLabel("Address").fill("10.1.2.3");
  await page.getByRole("button", { name: "Send To Gateway" }).click();
  await expect(page.getByRole("row").filter({ hasText: "lab-test.home" })).toContainText("Queued");
});

test("public projection follows edits and signing out", async ({ page }) => {
  await page.goto("/apps");
  await expect(page.locator(".app-tile")).toHaveCount(16);
  await page.getByRole("button", { name: "Pin Grafana" }).click();
  await expect(page.locator(".app-tile").nth(6)).toContainText("Grafana");
  await page.getByRole("button", { name: "Unpin Grafana" }).click();
  await expect(page.getByRole("button", { name: "Pin Grafana" })).toBeVisible();
  await page.getByRole("link", { name: "Manage Apps" }).click();
  await page.getByRole("button", { name: "Add App" }).click();
  const dialog = page.getByRole("dialog");
  await expect(dialog.getByRole("radio", { name: /Signed-In Users/ })).toBeChecked();
  await dialog.getByLabel("Name", { exact: true }).fill("Test dashboard");
  await dialog.getByLabel("Address").fill("https://dashboard.example");
  await dialog.getByRole("button", { name: "Add App" }).click();
  await expect(page.getByRole("button", { name: "Edit Test dashboard" })).toBeVisible();
  await page.getByLabel("Access for Test dashboard").selectOption("Public");
  await expect(page.locator(".access-summary").getByText("Public").locator("..")).toContainText(
    "5"
  );
  await page.getByRole("button", { name: "Account menu" }).click();
  const response = page.waitForResponse(/__demo\/portal/);
  await page.getByRole("button", { name: "Sign Out" }).click();
  expect(await (await response).text()).not.toContain("milestones.lab.home");
  await expect(page.locator(".app-tile")).toHaveCount(5);
  await page.getByRole("button", { name: "Sign In" }).click();
  await expect(page.locator(".summary")).toBeVisible();
  await page.goto("/apps/manage");
  await page.getByRole("button", { name: "Edit Test dashboard" }).click();
  await dialog.getByRole("button", { name: "Delete App" }).click();
  await expect(dialog).toContainText("everyone");
  await dialog.getByRole("button", { name: "Delete App" }).click();
  await expect(dialog).toHaveCount(0);
  await expect(page.locator("tbody tr")).toHaveCount(16);
});

test("filter, expand and download logs", async ({ page }) => {
  await page.goto("/logs");
  await page.getByLabel("Level", { exact: true }).selectOption("Errors Only");
  await page.getByLabel("Search Logs").fill("ECONNREFUSED");
  await page.locator(".log-entry").first().click();
  await expect(page.locator(".expanded-line")).toContainText("database connection lost");
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Download" }).click();
  expect((await download).suggestedFilename()).toBe("headquarter.log");
  await page.getByRole("link", { name: "Open Device Logs" }).click();
  await expect(page.getByRole("heading", { name: "Log Sources" })).toBeVisible();
  await page.getByRole("link", { name: "Open In Logs" }).click();
  await expect(page).toHaveURL(/logs\?device=c02/);
});

test("role previews apply the access ladder and public visits only request public data", async ({
  page,
}) => {
  await page.goto("/settings?section=roles");
  const select = page.getByLabel("Preview App Access");
  for (const [label, count] of [
    ["User", 11],
    ["Manager", 14],
    ["Administrator", 16],
  ] as const) {
    await select.selectOption(label);
    await expect(page.locator(".role-apps>span")).toHaveCount(count);
  }
  const paths: string[] = [];
  page.on("request", (request) => {
    const path = new URL(request.url()).pathname;
    if (path.startsWith("/__demo/")) paths.push(path);
  });
  await page.goto("/public");
  await expect(page.locator(".app-tile")).toHaveCount(4);
  expect(paths).toEqual(["/__demo/public"]);
});

test("preferences persist and mobile routes fit", async ({ page }) => {
  await page.goto("/settings");
  await page.getByRole("button", { name: "Dark" }).click();
  await page.getByRole("button", { name: "Compact" }).click();
  await page.reload();
  await expect(page.locator("html")).toHaveAttribute("data-theme", "Dark");
  await expect(page.locator("html")).toHaveAttribute("data-density", "Compact");
  for (const width of [390, 320, 800]) {
    await page.setViewportSize({ width, height: 844 });
    for (const path of [
      "/",
      "/devices",
      "/devices/c02",
      "/devices/gateway/host-entries",
      "/devices/pixel/permissions",
      "/apps",
      "/apps/manage",
      "/logs",
      "/phone",
      "/settings",
      "/public",
    ]) {
      await page.goto(path);
      await expect(page.locator("h1")).toBeVisible();
      await page.evaluate(() => document.fonts.ready);
      expect
        .soft(
          await page.evaluate(() => document.documentElement.scrollWidth),
          `${path} at ${width}px`
        )
        .toBeLessThanOrEqual(width);
    }
  }
});
