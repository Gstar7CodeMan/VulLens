import assert from 'node:assert/strict';
import test from 'node:test';

import {
  clearGitHubScanCache,
  sanitizeGitHubToken,
  scanGitHubRepo,
} from '../src/lib/github-scanner.ts';
import {
  clearNetworkAuditLog,
  getNetworkAuditLog,
  guardedFetch,
  setNetworkModeGuard,
} from '../src/lib/network-guard.ts';

test('github-pat: sanitizeGitHubToken validates token format and blocks header injection', () => {
  assert.equal(sanitizeGitHubToken('  github_pat_abc123XYZ  '), 'github_pat_abc123XYZ');
  assert.equal(sanitizeGitHubToken('   '), undefined);
  assert.equal(sanitizeGitHubToken(undefined), undefined);

  assert.throws(() => sanitizeGitHubToken('ghp_abc\r\nX-Injected: evil'), /Invalid GitHub Personal Access Token/);
  assert.throws(() => sanitizeGitHubToken('ghp_abc def'), /Invalid GitHub Personal Access Token/);
  assert.throws(() => sanitizeGitHubToken('a'.repeat(300)), /Invalid GitHub Personal Access Token/);
});

test('github-pat: scans private repository via Contents API, never caches private manifests, and never logs PAT', async () => {
  const prevFetch = globalThis.fetch;
  const seenCalls = [];
  const samplePat = 'github_pat_unit_test_readonly_987654321';

  try {
    clearGitHubScanCache();
    clearNetworkAuditLog();
    setNetworkModeGuard('LIVE_OSV');

    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const hdrs = new Headers(init?.headers || {});
      seenCalls.push({ url, auth: hdrs.get('authorization'), accept: hdrs.get('accept') });

      if (url === 'https://api.github.com/repos/stackguard-gman/private-app') {
        return new Response(JSON.stringify({ default_branch: 'main', private: true }), { status: 200 });
      }
      if (url === 'https://api.github.com/repos/stackguard-gman/private-app/git/trees/main?recursive=1') {
        return new Response(
          JSON.stringify({
            truncated: false,
            tree: [{ path: 'package.json', type: 'blob', size: 120 }],
          }),
          { status: 200 }
        );
      }
      if (url === 'https://api.github.com/repos/stackguard-gman/private-app/contents/package.json?ref=main') {
        return new Response(JSON.stringify({ name: 'private-app', dependencies: { axios: '1.6.0' } }), {
          status: 200,
        });
      }
      return new Response('Not Found', { status: 404 });
    };

    const res1 = await scanGitHubRepo('stackguard-gman/private-app', undefined, undefined, {
      token: samplePat,
    });
    assert.equal(res1.isPrivate, true);
    assert.equal(res1.authenticated, true);
    assert.equal(res1.fromCache, false);
    assert.equal(res1.files.length, 1);
    assert.equal(res1.files[0].filename, 'stackguard-gman/private-app/package.json');

    // Every GitHub API call received Bearer PAT, and file was fetched via CORS-safe /contents/ API
    assert.equal(seenCalls.length, 3);
    assert.ok(seenCalls.every((c) => c.auth === `Bearer ${samplePat}`));
    assert.equal(seenCalls[2].accept, 'application/vnd.github.raw+json');

    // Re-scanning private repo must NOT be served from shared module cache
    const res2 = await scanGitHubRepo('stackguard-gman/private-app', undefined, undefined, {
      token: samplePat,
    });
    assert.equal(res2.fromCache, false);
    assert.equal(seenCalls.length, 6);

    // Network audit log must never record the raw token
    const auditSerialized = JSON.stringify(getNetworkAuditLog());
    assert.ok(!auditSerialized.includes(samplePat));
  } finally {
    globalThis.fetch = prevFetch;
    setNetworkModeGuard('AIR_GAPPED');
    clearNetworkAuditLog();
    clearGitHubScanCache();
  }
});

test('github-pat: surfaces actionable 401 error without echoing token and strips Authorization on non-GitHub hosts', async () => {
  const prevFetch = globalThis.fetch;
  const secretToken = 'ghp_super_secret_should_never_leak_99999';
  let osvReceivedAuth = null;

  try {
    setNetworkModeGuard('LIVE_OSV');

    globalThis.fetch = async (input, init) => {
      const url = typeof input === 'string' ? input : input.toString();
      const hdrs = new Headers(init?.headers || {});
      if (url.startsWith('https://api.osv.dev/')) {
        osvReceivedAuth = hdrs.get('authorization');
        return new Response(JSON.stringify({ results: [] }), { status: 200 });
      }
      return new Response(JSON.stringify({ message: 'Bad credentials' }), { status: 401 });
    };

    await assert.rejects(
      () => scanGitHubRepo('stackguard-gman/private-app', undefined, undefined, { token: secretToken }),
      (err) => {
        assert.match(err.message, /HTTP 401/);
        assert.ok(!err.message.includes(secretToken));
        return true;
      }
    );

    // Even if a caller accidentally passes Authorization to api.osv.dev, guardedFetch must strip it
    await guardedFetch('https://api.osv.dev/v1/querybatch', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${secretToken}`,
      },
      body: JSON.stringify({ queries: [] }),
    });
    assert.equal(osvReceivedAuth, null);
  } finally {
    globalThis.fetch = prevFetch;
    setNetworkModeGuard('AIR_GAPPED');
    clearNetworkAuditLog();
  }
});
