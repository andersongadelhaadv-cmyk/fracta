import { describe, expect, it } from 'vitest'
import { cspExitCode, formatCspCli } from '../csp-cli-format.js'
import { formatVerifyCli, verifyExitCode } from '../verify-cli-format.js'
import { parseFailOn } from '../args.js'
import type { CspCoverageReport, VerifyReport } from '@fracta/verify'

const finding = (severity: 'medium' | 'info', title: string) => ({
  id: 'x', runId: 'r', agent: 'CSP-coverage (browser)', category: 'security' as const,
  severity, title, description: 'd', recommendation: 'r', createdAt: new Date(),
})
const csp = (over: Partial<CspCoverageReport>): CspCoverageReport => ({
  url: 'https://x.com', verdict: 'ok', findings: [], evidence: { scriptsTotal: 12, violations: 0 }, verifiedAt: '', ...over,
})
const consent = (over: Partial<VerifyReport>): VerifyReport => ({
  url: 'https://x.com', verdict: 'ok', findings: [], verifiedAt: '',
  evidence: { trackers: [], cookiesSetBeforeConsent: [], cmp: { detected: false }, firedBeforeInteraction: false }, ...over,
})

describe('verify-csp', () => {
  it('página sem CSP não diz que a CSP cobre os scripts', () => {
    const out = formatCspCli(csp({}))
    expect(out).not.toMatch(/✅|CSP cobre/)
    expect(out).toMatch(/sem política de script/i)
  })

  it("com 'unsafe-inline' não diz que a CSP cobre os scripts", () => {
    const out = formatCspCli(csp({
      findings: [finding('info', "script-src permite 'unsafe-inline' — não restringe scripts")],
      evidence: { cspHeader: "script-src 'unsafe-inline'", scriptsTotal: 3, violations: 0 },
    }))
    expect(out).not.toMatch(/✅|CSP cobre/)
  })

  it('só Report-Only não é cobertura: nada é bloqueado', () => {
    const out = formatCspCli(csp({
      findings: [finding('info', 'CSP cobre 100% dos 3 script(s) (verificado em runtime)')],
      evidence: { cspReportOnlyHeader: "script-src 'self'", scriptsTotal: 3, violations: 0 },
    }))
    expect(out).not.toContain('✅')
    expect(out).toMatch(/Report-Only/)
  })

  it('sai 1 em inconclusivo e em achado acionável; 0 com cobertura provada', () => {
    expect(cspExitCode(csp({ verdict: 'inconclusive' }))).toBe(1)
    expect(cspExitCode(csp({ findings: [finding('medium', 'x')] }))).toBe(1)
    expect(cspExitCode(csp({ findings: [finding('info', 'CSP cobre 100%')] }))).toBe(0)
  })
})

describe('verify', () => {
  it('inconclusivo não imprime sucesso e sai com erro', () => {
    const r = consent({ verdict: 'inconclusive' })
    expect(formatVerifyCli(r)).toMatch(/INCONCLUSIVO/)
    expect(formatVerifyCli(r)).not.toMatch(/✅|nenhum tracker/)
    expect(verifyExitCode(r)).toBe(1)
  })

  it('página limpa de verdade segue ✅ e 0', () => {
    expect(formatVerifyCli(consent({}))).toContain('✅ nenhum tracker')
    expect(verifyExitCode(consent({}))).toBe(0)
  })
})

describe('--fail-on', () => {
  it('normaliza maiúsculas e espaços', () => {
    expect(parseFailOn('CRITICAL, High')).toEqual(['critical', 'high'])
  })
  it.each(['hihg', 'critical,alta', '', ','])('recusa "%s"', (v) => {
    expect(() => parseFailOn(v)).toThrow(/--fail-on/)
  })
})
