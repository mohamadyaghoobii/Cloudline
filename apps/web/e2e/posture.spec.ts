import { expect, test } from "@playwright/test";

async function loadSample(page: import("@playwright/test").Page, name: RegExp) {
  await page.getByRole("button", { name }).first().click();
}

test("homepage renders the editor and samples", async ({ page }) => {
  await page.goto("/");
  await expect(page.getByRole("heading", { name: /Review cloud exposure/i })).toBeVisible();
  await expect(page.getByText("Sample inventories")).toBeVisible();
  await expect(page.getByLabel("Cloud inventory snapshot")).toBeVisible();
});

test("analyzing a risky AWS sample shows score, findings and remediation", async ({ page }) => {
  await page.goto("/");
  await loadSample(page, /Risky AWS inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();

  await expect(page.getByRole("heading", { name: /Cloud posture score/i })).toBeVisible();
  await expect(page.getByText(/grade/i).first()).toBeVisible();
  await expect(page.getByText(/critical/i).first()).toBeVisible();

  await expect(page.getByText("Risk review")).toBeVisible();
  await page.getByRole("button", { name: /security group exposes/i }).first().click();
  await expect(page.getByRole("heading", { name: "Remediation" }).first()).toBeVisible();
});

test("hardened AWS sample produces fewer findings than risky", async ({ page }) => {
  await page.goto("/");
  await loadSample(page, /Risky AWS inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();
  await expect(page.getByText("Analyzed resources")).toBeVisible();
  const riskyText = await page.locator("#findings .finding").count();

  await loadSample(page, /Hardened AWS inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();
  await expect(page.getByText(/No posture findings/i)).toBeVisible();
  const hardenedText = await page.locator("#findings .finding").count();
  expect(hardenedText).toBeLessThan(riskyText);
});

test("Azure sample detects the Azure provider", async ({ page }) => {
  await page.goto("/");
  await loadSample(page, /Risky Azure inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();
  await expect(page.locator(".provider-azure").first()).toBeVisible();
});

test("GCP sample produces cloud findings", async ({ page }) => {
  await page.goto("/");
  await loadSample(page, /Risky GCP inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();
  await expect(page.locator(".provider-gcp").first()).toBeVisible();
  expect(await page.locator("#findings .finding").count()).toBeGreaterThan(0);
});

test("assistant generates a local posture narrative", async ({ page }) => {
  await page.goto("/");
  await loadSample(page, /Risky AWS inventory/i);
  await page.getByRole("button", { name: /Run review/i }).click();
  await page.getByRole("button", { name: /Generate summary/i }).click();
  await expect(page.locator(".narrative")).toBeVisible();
  await expect(page.getByText(/local mode/i)).toBeVisible();
});
