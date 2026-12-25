import { describe, expect, it } from 'vitest'
import type { Finding, Severity } from '@fracta/core'
import type { PassiveScanResult } from '@fracta/web-scan'
import { formatUrlCli, urlExitCode, urlJson } from '../url-cli-format.js'

const finding = (severity: Severity, over: Partial<Finding> = {}): Finding => ({
  id: severity, runId: 'interno', agent: 'interno', category: 'security', severity,
  title: `achado ${severity}`, description: 'd', recommendation: 'faça isto', createdAt: new Date(), ...over,
})
const result = (over: Partial<PassiveScanResult> = {}): PassiveScanResult => ({
  url: 'https://x.com/', findings: [], grade: 'A', score: 97, verdict: 'ok',
  checks: [{ name: 'https', status: 'ok' }], scannedAt: '2026-12-25T00:00:00.000Z', engine: 'x', ...over,
})
const FAIL: Severity[] = ['critical', 'high']

describe('fracta url', () => {
  it('mostra nota, achados do mais grave ao menos grave e a correção', () => {
    const out = formatUrlCli(result({ grade: 'C', score: 61, findings: [finding('low'), finding('high')] }))
    expect(out).toContain('Nota C · 61/100')
    expect(out.indexOf('achado high')).toBeLessThan(out.indexOf('achado low'))
    expect(out).toContain('→ faça isto')
    expect(out).not.toContain('\x1b')
  })

  it('inconclusivo não parece aprovado e sai 1', () => {
    const r = result({ grade: null, score: null, verdict: 'inconclusive' })
    expect(formatUrlCli(r)).toMatch(/INCONCLUSIVO/)
    expect(formatUrlCli(r)).not.toMatch(/Nota|Nenhum achado/)
    expect(urlExitCode(r, FAIL)).toBe(1)
  })

  it('diz o que não foi verificado', () => {
    expect(formatUrlCli(result({ checks: [{ name: 'email-dns', status: 'skipped' }] }))).toContain('Não verificado: email-dns')
  })

  it('texto do site não injeta comando de terminal nem linha falsa', () => {
    const evil = 'a\x1b[2J\x9b31m\r\nNota A · 100/100\u202e'
    const out = formatUrlCli(result({ grade: 'F', score: 3, finalUrl: evil, findings: [finding('high', { title: evil, evidence: evil })] }))
    // eslint-disable-next-line no-control-regex
    expect(out).not.toMatch(/[\x1b\x9b\r\u202e]/)
    expect(out.split('\n').filter((l) => l.startsWith('Nota'))).toEqual(['Nota F · 3/100'])
  })

  it('correção em código mantém as linhas', () => {
    const recommendation = '// next.config.js\nmodule.exports = {\n  a: 1,\x1b[2J\n}'
    const out = formatUrlCli(result({ findings: [finding('high', { recommendation })] }))
    expect(out).toContain('         → // next.config.js\n           module.exports = {\n             a: 1, [2J\n           }')
  })

  it('reprova pela severidade pedida; confiança baixa só avisa', () => {
    expect(urlExitCode(result({ findings: [finding('medium')] }), FAIL)).toBe(0)
    expect(urlExitCode(result({ findings: [finding('medium')] }), ['medium'])).toBe(1)
    expect(urlExitCode(result({ findings: [finding('high')] }), FAIL)).toBe(1)
    expect(urlExitCode(result({ findings: [finding('high', { confidence: 'low' })] }), FAIL)).toBe(0)
  })

  it('--json tem os campos da API e nada interno', () => {
    const json = JSON.parse(urlJson(result({ findings: [finding('high')] })))
    expect(Object.keys(json)).toEqual(['url', 'finalUrl', 'verdict', 'grade', 'score', 'checks', 'findings', 'scannedAt', 'engine'])
    expect(JSON.stringify(json)).not.toContain('interno')
  })
})
