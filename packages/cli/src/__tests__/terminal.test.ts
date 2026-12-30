import { expect, it } from 'vitest'
import { formatCspCli } from '../csp-cli-format.js'
import { formatVerifyCli } from '../verify-cli-format.js'

const finding = (severity: string) => ({ severity, title: 'a\x1b]0;hack\x07\nb' }) as never

it('título vindo da página não controla o terminal', () => {
  const evidence = { scriptsTotal: 1, violations: 0, cspHeader: 'x' }
  const base = { url: 'https://x.test', verdict: 'ok' as const, verifiedAt: '' }
  for (const out of [
    formatCspCli({ ...base, findings: [finding('medium')], evidence }),
    formatCspCli({ ...base, findings: [finding('info')], evidence }),
    formatVerifyCli({ ...base, findings: [finding('low')], evidence: { trackers: [], cookiesSetBeforeConsent: [], cmp: { detected: false }, firedBeforeInteraction: false } }),
  ]) {
    // eslint-disable-next-line no-control-regex
    expect(out).not.toMatch(/[\x07\x1b]/)
    expect(out).toContain('a ]0;hack b')
  }
})
