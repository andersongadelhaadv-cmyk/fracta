import type { Finding } from '@fracta/core'
import { analyzeCspCoverage, type ScriptTag, type CspViolation } from './csp-coverage.js'
import { assertPublicHost } from './ssrf.js'
import { openGuardedPage } from './guarded-page.js'
import { BrowserUnavailableError } from './errors.js'
import { launchWithFallback, defaultLoader, type BrowserLoader, type PageLike } from './verifier.js'

export interface CspCoverageReport {
  url: string
  verdict: 'ok' | 'inconclusive'
  findings: Finding[]
  evidence: {
    cspHeader?: string
    cspReportOnlyHeader?: string
    scriptsTotal: number
    violations: number
  }
  verifiedAt: string
}

/** O que esta verificação usa além da casca comum: init script, para ouvir as violações. */
interface CspPage extends PageLike {
  addInitScript(script: string): Promise<void>
}

interface NavResponse { headers?(): Record<string, string> }

type HostResolver = (host: string) => Promise<string[]>

// Registrado ANTES de qualquer script da página: acumula os SecurityPolicyViolationEvent
// em window.__fractaCsp para leitura pós-load. É o que dá a prova em runtime (não heurística).
const INIT_SCRIPT = `(() => {
  window.__fractaCsp = [];
  document.addEventListener('securitypolicyviolation', (e) => {
    window.__fractaCsp.push({
      violatedDirective: e.violatedDirective || e.effectiveDirective || '',
      blockedURI: e.blockedURI || 'inline',
      disposition: e.disposition || 'enforce',
    });
  });
})()`

/**
 * O que volta do `evaluate` é escrito pela página, que pode trocar até o `Array.from`:
 * só passa o que tem o tipo esperado, com teto.
 */
export function readObserved(raw: unknown): { violations: CspViolation[]; scripts: ScriptTag[] } {
  const o = (raw ?? {}) as { violations?: unknown; scripts?: unknown }
  const list = (v: unknown) => (Array.isArray(v) ? v.slice(0, 5_000) : [])
    .filter((x): x is Record<string, unknown> => typeof x === 'object' && x !== null)
  const text = (v: unknown) => (typeof v === 'string' ? v.slice(0, 500) : '')
  return {
    violations: list(o.violations).map((v) => ({
      violatedDirective: text(v.violatedDirective),
      blockedURI: text(v.blockedURI) || 'inline',
      disposition: v.disposition === 'report' ? 'report' : 'enforce',
    })),
    scripts: list(o.scripts).map((s) => ({
      inline: s.inline === true,
      src: text(s.src) || undefined,
      hasNonce: s.hasNonce === true,
      hasIntegrity: s.hasIntegrity === true,
    })),
  }
}

const READ_SCRIPT = `(() => ({
  violations: window.__fractaCsp || [],
  scripts: Array.from(document.querySelectorAll('script')).map((s) => ({
    inline: !s.src,
    src: s.src || undefined,
    hasNonce: !!(s.nonce || s.getAttribute('nonce')),
    hasIntegrity: !!s.getAttribute('integrity'),
  })),
}))()`

/**
 * Auditor de CSP em RUNTIME: carrega a página num browser real, captura as
 * violações que o próprio browser dispara e prova a cobertura de cada <script>
 * — o que um check de header (que só lê a política) jamais pegaria. Reusa a
 * casca SSRF-safe do RuntimeVerifier (validação de host por-hop no redirect).
 */
export class RuntimeCspVerifier {
  private readonly loadBrowser: BrowserLoader
  private readonly allowPrivate: boolean
  private readonly resolver?: HostResolver
  constructor(opts: { loadBrowser?: BrowserLoader; allowPrivateForTest?: boolean; resolver?: HostResolver } = {}) {
    this.loadBrowser = opts.loadBrowser ?? defaultLoader
    this.allowPrivate = !!opts.allowPrivateForTest
    this.resolver = opts.resolver
    if (opts.allowPrivateForTest && process.env.NODE_ENV !== 'test') {
      throw new Error('allowPrivateForTest só é permitido em teste (NODE_ENV=test)')
    }
  }

  async verifyCoverage(input: string, opts: { timeoutMs?: number } = {}): Promise<CspCoverageReport> {
    const url = new URL(/^https?:\/\//.test(input) ? input : `https://${input}`)
    const saas = url.hostname
    const timeout = opts.timeoutMs ?? 15000

    const inconclusive = (): CspCoverageReport => ({
      url: url.toString(),
      verdict: 'inconclusive',
      findings: [],
      evidence: { scriptsTotal: 0, violations: 0 },
      verifiedAt: new Date().toISOString(),
    })

    await assertPublicHost(saas, { allowPrivate: this.allowPrivate, resolver: this.resolver })

    let pw
    try {
      pw = await this.loadBrowser()
    } catch {
      throw new BrowserUnavailableError(
        'Auditoria de CSP em runtime precisa do Playwright (opt-in). Instale junto do Fracta: `npm i -g fractascan playwright-core` (usa o Chrome do sistema; ou `npx playwright install chromium`).',
      )
    }

    const browser = await launchWithFallback(pw.chromium)
    try {
      const guarded = await openGuardedPage(browser, { allowPrivate: this.allowPrivate, resolver: this.resolver })
      const page = guarded.page as CspPage
      await page.addInitScript(INIT_SCRIPT)

      let cspHeader: string | undefined
      let cspReportOnlyHeader: string | undefined
      const targetUrl = url.toString()

      try {
        // A CSP que importa é a da resposta final, depois dos redirects.
        const nav = (await page.goto(targetUrl, { waitUntil: 'networkidle', timeout })) as NavResponse | null
        const h = nav?.headers?.()
        cspHeader = h?.['content-security-policy']
        cspReportOnlyHeader = h?.['content-security-policy-report-only']
      } catch {
        return inconclusive()
      }
      if (!(await guarded.hostAllowed(page.url()))) return inconclusive()

      const observed = readObserved(await page.evaluate<unknown>(READ_SCRIPT))

      const findings = analyzeCspCoverage({
        saas,
        runId: url.toString(),
        cspHeader,
        cspReportOnlyHeader,
        scripts: observed.scripts,
        violations: observed.violations,
      })

      return {
        url: targetUrl,
        verdict: 'ok',
        findings,
        evidence: {
          cspHeader,
          cspReportOnlyHeader,
          scriptsTotal: observed.scripts.length,
          violations: observed.violations.length,
        },
        verifiedAt: new Date().toISOString(),
      }
    } finally {
      await browser.close()
    }
  }
}
