import { expect, it } from 'vitest'
import { RuntimeCspVerifier } from '../csp-coverage-verifier.js'
import { analyzeCspCoverage } from '../csp-coverage.js'
import type { BrowserLoader } from '../verifier.js'

it('lê a CSP da página final quando a URL digitada redireciona', async () => {
  const page = {
    addInitScript: async () => {},
    route: async () => {},
    goto: async () => ({ headers: () => ({ 'content-security-policy': "script-src 'self' 'unsafe-inline'" }) }),
    url: () => 'http://127.0.0.1/home',
    evaluate: async () => ({ violations: [], scripts: [] }),
  }
  const browser = { newContext: async () => ({ newPage: async () => page, cookies: async () => [] }), close: async () => {} }
  const loadBrowser = (async () => ({ chromium: { launch: async () => browser } })) as unknown as BrowserLoader
  const r = await new RuntimeCspVerifier({ allowPrivateForTest: true, loadBrowser }).verifyCoverage('http://127.0.0.1/')
  expect(r.evidence.cspHeader).toContain('unsafe-inline')
  expect(r.findings[0].title).toMatch(/unsafe-inline/)
})

it("'unsafe-inline' ao lado de nonce é ignorado pelo browser: não vira alerta", () => {
  const [f] = analyzeCspCoverage({
    saas: 'x', runId: 'r', scripts: [], violations: [], cspHeader: "script-src 'nonce-abc' 'unsafe-inline'",
  })
  expect(f.title).toMatch(/^CSP cobre/)
})
