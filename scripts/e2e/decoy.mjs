// A decoy account made the way an admin makes one: in the admin portal, where the browser rolls
// and encrypts the made-up vault. Needs the switch `honeypot` on and an admin account.
//
//   node scripts/e2e/decoy.mjs <origin> <admin email> <admin password> create <decoy email> <decoy password>
//   node scripts/e2e/decoy.mjs <origin> <admin email> <admin password> log [screenshot]
//
// `log` prints the honeypot page's text (decoys, hits, the decoy's action log) for the caller to
// check, and with a path saves a screenshot of it.

import { chromium } from 'playwright';

const [origin, email, password, mode, ...rest] = process.argv.slice(2);
if (!mode) {
  console.error('usage: decoy.mjs <origin> <admin email> <admin password> create|log …');
  process.exit(2);
}

const browser = await chromium.launch({
  executablePath: process.env.CHROMIUM || undefined,
  args: process.env.CHROMIUM_ARGS ? process.env.CHROMIUM_ARGS.split(' ') : [],
});
const context = await browser.newContext({ ignoreHTTPSErrors: true, locale: 'de-DE', viewport: { width: 1280, height: 1600 } });
const page = await context.newPage();
try {
  await page.goto(origin);
  await page.getByRole('heading', { name: 'Anmelden' }).waitFor({ timeout: 30000 });
  await page.getByLabel('E-Mail-Adresse').fill(email);
  await page.locator('input[type=password]').first().fill(password);
  await page.getByRole('button', { name: 'Anmelden', exact: true }).click();
  await page.getByPlaceholder(/Tresor durchsuchen/).waitFor({ timeout: 30000 });

  await page.goto(`${origin}/admin#/security/honeypot`);
  await page.getByRole('heading', { name: 'Köder-Konten', exact: true }).waitFor({ timeout: 30000 });

  if (mode === 'create') {
    const [decoyEmail, decoyPassword] = rest;
    await page.getByRole('button', { name: 'Köder-Konto anlegen …' }).click();
    const dialog = page.locator('.modal');
    await dialog.getByLabel('E-Mail-Adresse').fill(decoyEmail);
    await dialog.getByLabel('Name', { exact: true }).fill('Anna Berg');
    await dialog.getByLabel('Passwort des Köders').fill(decoyPassword);
    await dialog.getByLabel('Notiz').fill('e2e');
    await dialog.getByRole('button', { name: 'Anlegen' }).click();
    await page.getByText(`Angelegt: ${decoyEmail}`).waitFor({ timeout: 60000 });
    console.log(`decoy ${decoyEmail} created`);
  } else {
    // The action log is filled in the background: wait until it has rows.
    await page.getByText('Noch keine Aktionen.').waitFor({ state: 'detached', timeout: 15000 }).catch(() => {});
    await page.waitForTimeout(500);
    console.log(await page.locator('main, .stage').first().innerText());
    if (rest[0]) await page.screenshot({ path: rest[0], fullPage: true });
  }
} finally {
  await browser.close();
}
