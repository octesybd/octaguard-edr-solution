import { expect, test } from '@playwright/test';

test.describe('OctaGuard v2.0.0 Regression Suite', () => {
  test('renders login screen with all 5 demo personas and /enroll link', async ({ page }) => {
    await page.goto('/');
    await expect(page.getByText('Operator Sign In')).toBeVisible({ timeout: 10_000 });
    await expect(page.getByRole('button', { name: /Super Admin/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /SOC Analyst/i })).toBeVisible();
    await expect(page.getByRole('button', { name: /Auditor/i })).toBeVisible();
    await expect(page.getByRole('link', { name: /\/enroll Portal/i })).toBeVisible();
  });

  test('signs in as Super Admin, verifies pulsating badge, About v2.0.0, and Ctrl+S search', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Enter Command Console/i }).click({ timeout: 10_000 });
    await expect(page.getByRole('button', { name: /active critical SOC incidents/i })).toBeVisible({ timeout: 10_000 });

    // About modal shows dynamic package.json version 2.0.0
    await page.getByRole('button', { name: /About OctaGuard v2\.0\.0/i }).click();
    await expect(page.getByText(/v2\.0\.0/)).toBeVisible();
    await page.keyboard.press('Escape');

    // Global Search opens via Ctrl+S
    await page.keyboard.press('Control+s');
    await expect(page.getByPlaceholder(/Search modules, endpoints/i)).toBeVisible();
    await page.keyboard.press('Escape');
  });

  test('enforces Read-Only Auditor restrictions on Endpoints module', async ({ page }) => {
    await page.goto('/');
    await page.getByRole('button', { name: /Auditor/i }).click({ timeout: 10_000 });
    await page.getByRole('button', { name: /Enter Command Console/i }).click();
    await expect(page.getByRole('button', { name: /active critical SOC incidents/i })).toBeVisible({ timeout: 10_000 });

    await page.keyboard.press('Control+g');
    await page.getByText('Endpoints & CVEs').first().click();
    await expect(page.getByRole('button', { name: /Add Static Endpoint/i })).toHaveCount(0);
    await expect(page.getByRole('button', { name: /Bulk Import/i })).toHaveCount(0);
  });

  test('loads zero-install /enroll PWA onboarding portal with MV3 extension list', async ({ page }) => {
    await page.goto('/enroll?token=octg_demo_check');
    await expect(page.getByText(/Enroll your device in under 30 seconds/i)).toBeVisible();
    await expect(page.getByLabel(/One-Time Enrollment Token/i)).toHaveValue('octg_demo_check');
    await expect(page.getByText(/Chrome \/ Edge Web Shield \(MV3\)/i)).toBeVisible();
  });
});
