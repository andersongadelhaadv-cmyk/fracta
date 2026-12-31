import { describe, expect, it } from 'vitest'
import type { Finding } from '@fracta/core'
import { ENGINE_VERSION, grade, type PassiveScanResult } from '@fracta/web-scan'
import { LETTERS } from '@/components/SummaryPanel'
import { withFixPlan } from '../fix-plan'
import { summarize } from '../report-summary'

let n = 0
const f = (severity: Finding['severity'], title: string, agent = 'HEADERS Agent'): Finding => ({
  id: `f${++n}`, runId: 'r', agent, category: 'security', severity, title, description: 'd', recommendation: 'r', createdAt: new Date(0),
})
const report = (findings: Finding[], over: Partial<PassiveScanResult> = {}): PassiveScanResult => ({
  url: 'https://a.com/', findings, ...grade(findings), verdict: 'ok', checks: [], scannedAt: '2026-12-31T00:00:00.000Z', engine: ENGINE_VERSION, ...over,
})
const HSTS = () => f('high', 'Security header ausente: strict-transport-security')
const NO_HTTPS = () => f('critical', 'Site servido sem HTTPS', 'HTTPS Check')
const NOSNIFF = () => f('medium', 'Security header ausente: x-content-type-options')
const NO_CSP = () => f('medium', 'Content-Security-Policy ausente')
const DMARC_LOW = () => f('low', 'DMARC em modo monitor (p=none) em a.com', 'DNS Agent')
const cspLow = (what: string) => f('low', `CSP sem ${what}`)
const OFF = { verdict: 'inconclusive', grade: null, score: null } as const

describe('frase do topo', () => {
  it.each([
    ['risco principal é o mais grave', report([NOSNIFF(), HSTS()]), 'Principal risco encontrado', /Wi-Fi público/],
    ['na mesma gravidade vale o impacto', report([NOSNIFF(), NO_CSP(), f('medium', 'HTTP não redireciona para HTTPS', 'HTTPS Check')]), 'Principal risco encontrado', /link antigo/],
    ['nota alta', report([DMARC_LOW()]), 'Em resumo', /^A nota é alta no que foi verificado, .*: a regra contra e-mails falsos/],
    ['só ajustes leves', report([1, 2, 3, 4].map((i) => f('low', `Leve ${i}`))), 'Em resumo', /^Nenhuma falha grave ou média .* 4 ajustes leves/],
    ['sem achados', report([f('info', 'Server header presente (informativo): server')]), 'Em resumo', /^Nada a corrigir no que foi verificado\.$/],
    ['sem achados, com etapa pulada', report([], { checks: [{ name: 'email-dns', status: 'skipped' }] }), 'Em resumo', /parte da análise não pôde ser feita/],
    ['inconclusivo', report([], OFF), 'Em resumo', /^Não dá para dizer/],
    ['inconclusivo com certificado inválido', report([f('critical', 'Certificado TLS inválido', 'HTTPS Check')], OFF), 'Principal risco encontrado', /certificado de segurança é inválido/],
    ['inconclusivo com achado de e-mail', report([DMARC_LOW()], OFF), 'Em resumo', /não pôde ser lida, mas já há o que corrigir/],
    ['página de erro', report([HSTS(), f('info', 'A página analisada é de erro (HTTP 404)', 'HTTP Status')]), 'Em resumo', /página de erro \(HTTP\s404\), e a nota vale só para ela/],
    ['título que o resumo não conhece', report([HSTS(), f('critical', 'Falha nova')]), 'Principal risco encontrado', /^Falha nova\.$/],
  ])('%s', (_name, result, label, expected) => {
    const s = withFixPlan(result)
    expect(s.label).toBe(label)
    expect(s.headline).toMatch(expected)
    // "conexão segura" é nome de verificação; o site nunca é chamado de seguro.
    expect(`${s.headline} ${s.note ?? ''}`).not.toMatch(/sem riscos|site (é|está) seguro|100%/i)
  })
})

describe('correções que mais sobem a nota', () => {
  it('ganho individual aparece quando a soma bate com o total', () => {
    const { plan } = withFixPlan(report([DMARC_LOW(), NOSNIFF(), HSTS(), NO_CSP()]))
    expect(plan).toMatchObject({ kind: 'best', pending: 4, after: { grade: 'A', score: 97, gain: 41 } })
    expect(plan!.fixes.map((x) => x.gain)).toEqual([20, 11, 10])
  })

  it('teto do HTTPS: o ganho é do conjunto, e nenhum item promete pontos sozinho', () => {
    const findings = [NO_HTTPS(), HSTS(), NOSNIFF()] // 35 pontos, abaixo do teto de 39
    const capped = withFixPlan(report([findings[0], DMARC_LOW()])) // 62, limitada a 39
    expect(capped.plan).toMatchObject({ kind: 'best', after: { score: 100, gain: 61 } })
    expect(capped.plan!.fixes.every((x) => x.gain === undefined)).toBe(true)
    expect(withFixPlan(report(findings)).plan!.after!.score).toBe(100)
  })

  it('teto do CSP: item que não acrescenta nada fica de fora', () => {
    // 5 leves de CSP somam 15 e descontam 11: tirar um só ainda desconta 11 (12 → 11).
    const csp = ['default-src', "object-src 'none'", 'form-action', 'base-uri', 'frame-ancestors'].map(cspLow)
    const { plan } = withFixPlan(report([...csp, HSTS(), NOSNIFF()]))
    expect(plan!.fixes.map((x) => x.severity)).toEqual(['high', 'medium'])
    expect(plan).toMatchObject({ pending: 7, after: { score: 89, gain: 30 } })
  })

  it('CSP sozinho: só o conjunto de três rende o máximo', () => {
    const { plan } = withFixPlan(report(['default-src', "object-src 'none'", 'form-action', 'base-uri', 'frame-ancestors'].map(cspLow)))
    expect(plan!.fixes).toHaveLength(3)
    expect(plan).toMatchObject({ after: { score: 94, gain: 5 } })
    expect(plan!.fixes.every((x) => x.gain === undefined)).toBe(true)
  })

  it('nota zero que não sai do lugar: mostra as mais graves, sem nota futura', () => {
    const { plan } = withFixPlan(report(Array.from({ length: 9 }, (_, i) => f('high', `Grave ${i}`))))
    expect(plan).toMatchObject({ kind: 'floor', fixes: [{ title: 'Grave 0' }, { title: 'Grave 1' }, { title: 'Grave 2' }] })
    expect(plan!.after).toBeUndefined()
  })

  it('empate fica com a primeira por prioridade, e a mesma análise dá sempre o mesmo resumo', () => {
    const result = report(Array.from({ length: 6 }, (_, i) => f('medium', `Média ${i}`)))
    expect(withFixPlan(result).plan!.fixes.map((x) => x.title)).toEqual(['Média 0', 'Média 1', 'Média 2'])
    expect(withFixPlan(result)).toEqual(withFixPlan(result))
  })

  it.each([
    ['regras antigas', { engine: '2026-01-01' }],
    ['sem versão', { engine: undefined }],
    ['nota que o grader atual não reproduz', { score: 12 }],
  ])('%s: não simula', (_name, over) => {
    const { plan } = withFixPlan(report([DMARC_LOW(), HSTS()], over))
    expect(plan!.kind).toBe('old-rules')
    expect(plan!.after).toBeUndefined()
    expect(plan!.fixes.map((x) => [x.severity, x.gain])).toEqual([['high', undefined], ['low', undefined]])
  })

  it('sem o que corrigir não há lista, e o resumo do navegador nunca traz ganho', () => {
    expect(withFixPlan(report([])).plan).toBeNull()
    expect(summarize(report([HSTS()])).plan).toMatchObject({ kind: 'severity', pending: 1 })
    expect(summarize(report([HSTS()])).plan).not.toHaveProperty('after')
  })
})

it('a régua do resumo usa as mesmas faixas do grader', () => {
  const seen = new Set<number>()
  for (let lows = 0; lows < 10; lows++) for (let mediums = 0; mediums < 11; mediums++) for (const csp of [[], [NO_CSP()]]) {
    const { grade: letter, score } = grade([...csp, ...Array.from({ length: lows }, () => f('low', 'x')), ...Array.from({ length: mediums }, () => f('medium', 'y'))])
    expect(LETTERS.findLast(([, from]) => score >= from)?.[0]).toBe(letter)
    seen.add(score)
  }
  // As duas bordas de cada faixa foram exercidas.
  for (const [, from] of LETTERS.slice(1)) expect([seen.has(from), seen.has(from - 1)]).toEqual([true, true])
})
