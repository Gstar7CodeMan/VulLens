import { defineConfig, devices } from '@playwright/test';

const isCI = Boolean(process.env.CI);
const recordDemoVideo = process.env.PW_VIDEO === 'on';

export default defineConfig({
  testDir: './e2e',
  fullyParallel: true,
  forbidOnly: isCI,
  retries: isCI ? 2 : 0,
  workers: isCI ? 2 : undefined,
  timeout: 45_000,
  expect: {
    timeout: 10_000,
  },
  reporter: [
    ['list'],
    ['html', { outputFolder: 'playwright-report', open: 'never' }],
  ],
  outputDir: 'test-results',
  use: {
    baseURL: 'http://127.0.0.1:3000',
    viewport: { width: 1280, height: 720 },
    trace: isCI ? 'retain-on-failure' : 'on-first-retry',
    screenshot: 'only-on-failure',
    video: recordDemoVideo
      ? { mode: 'on', size: { width: 1280, height: 720 } }
      : { mode: 'retain-on-failure', size: { width: 1280, height: 720 } },
  },
  projects: [
    {
      name: 'chromium',
      use: { ...devices['Desktop Chrome'] },
    },
  ],
  webServer: process.env.LIVE_SITE_URL
    ? undefined
    : {
        command: 'npm run preview -- --host 127.0.0.1 --port 3000 --strictPort',
        url: 'http://127.0.0.1:3000',
        reuseExistingServer: !isCI,
        timeout: 60_000,
      },
});
