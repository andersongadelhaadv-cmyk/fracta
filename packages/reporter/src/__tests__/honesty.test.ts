import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { mkdtemp, readFile, rm, stat } from 'fs/promises'
import { tmpdir } from 'os'
import { join } from 'path'
import { FractaReporter } from '../index.js'
import { buildScorecard, classifyOwasp } from '../scorecard.js'
import { toSarif } from '../sarif.js'
import type { AuditReport, CheckResult, Finding } from '@fracta/core'

const f = (over: Partial<Finding>): Finding => ({
  id: 'x', runId: 'r', agent: 'A', category: 'security', severity: 'high',
  title: 't', description: 'd', recommendation: 'r', createdAt: new Date(), ...over,
})
const check = (agent: string, status: CheckResult['status'] = 'ok'): CheckResult =>
  ({ agent, camada: 'security', status, durationMs: 1, findings: [] })

function report(over: Partial<AuditReport> = {}): AuditReport {
  const at = new Date('2026-12-24T00:00:00Z')
  return {
    runId: 'aaaaaaaa-1111', target: 'Demo', saas: 'Demo', startedAt: at, finishedAt: at, durationMs: 0,
    summary: { total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0 },
    findings: [], passed: true, verdict: 'passed', timestamp: at.toISOString(),
    targetHealth: { repoAccessible: true, status: 'healthy' }, checks: [],
    resumo: { porSeveridade: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, regressoes: 0, checksComErro: [], checksPulados: [] },
    ...over,
  }
}

let dir: string
beforeAll(async () => { dir = await mkdtemp(join(tmpdir(), 'fracta-honesty-')) })
afterAll(async () => { await rm(dir, { recursive: true, force: true }) })
const save = (r: AuditReport) => new FractaReporter({ outputDir: dir }).save(r)
const markdown = async (r: AuditReport) => readFile((await save(r)).mdPath, 'utf-8')

describe('scorecard só dá ✅ ao que foi verificado', () => {
  it('categoria sem check em ok → não verificado', async () => {
    const md = await markdown(report({ checks: [check('HEADERS Agent'), check('IDOR Agent', 'skipped')] }))
    expect(md).toContain('Limpo em **2/10**') // A02 e A05, do HEADERS Agent
    expect(md).toMatch(/A01 — .*⊘ não verificado/)
    expect(md).toMatch(/A05 — .*✅ sem achados/)
  })

  it('A09 nunca sai verde: não existe check para ela', () => {
    const rows = buildScorecard([], ['HEADERS Agent', 'SEMGREP Agent', 'STACK Agent'].map(a => check(a)))
    expect(rows.find(r => r.id === 'A09')!.verified).toBe(false)
  })

  it('STRIPE Agent e skills, que saem ok sem a stack, não verificam categoria sozinhos', () => {
    const rows = buildScorecard([], ['STRIPE Agent', 'NestJS Skill', 'Supabase Skill'].map(a => check(a)))
    expect(rows.every(r => !r.verified)).toBe(true)
  })

  it('cobertura parcial cita o check que não rodou', async () => {
    const md = await markdown(report({ checks: [check('STACK Agent'), check('SEMGREP Agent', 'skipped')] }))
    expect(md).toMatch(/A03 — .*parcial: SEMGREP Agent não rodou/)
  })

  it('agente que terminou ok avisando que não testou não verifica a categoria', () => {
    const aviso = f({ agent: 'IDOR Agent', severity: 'info', title: 'IDOR Agent — autenticação não configurada' })
    const a01 = buildScorecard([aviso], [check('IDOR Agent')]).find(r => r.id === 'A01')!
    expect(a01.verified).toBe(false)
    expect(a01.count).toBe(0)
  })
})

describe('achados sem CWE caem na categoria certa', () => {
  it.each([
    ['HEADERS Agent', 'security', 'Security header ausente: strict-transport-security', 'A02'],
    ['HEADERS Agent', 'security', 'Security header ausente: x-frame-options', 'A05'],
    ['HEADERS Agent', 'security', 'CORS reflete origem arbitrária', 'A05'],
    ['SECRETS Agent', 'secrets', 'Segredo versionado: aws-key em a.ts', 'A07'],
    ['INFRA Agent', 'infra', 'Porta de banco exposta à internet: Postgres (5432)', 'A05'],
    ['INFRA Agent', 'infra', 'SSH permite autenticação por senha', 'A07'],
  ] as const)('%s / %s: %s → %s', (agent, category, title, owasp) => {
    expect(classifyOwasp(f({ agent, category, title }))).toBe(owasp)
  })

  it('dependência é A06 mesmo quando o advisory cita um CWE de injeção', () => {
    expect(classifyOwasp(f({ agent: 'DEPENDENCIES Agent', category: 'deps', references: ['CWE-79'] }))).toBe('A06')
  })
})

describe('supressão vale nos três formatos', () => {
  const suprimido = f({ id: 's1', title: 'FALSO POSITIVO', severity: 'critical', status: 'suppressed', references: ['CWE-89'] })
  const real = f({ id: 'r1', title: 'ACHADO REAL', severity: 'high', references: ['CWE-89'] })

  it('md: fora da ação prioritária (inclusive na ordem do LLM) e do scorecard; listado à parte', async () => {
    for (const prioritization of [undefined, { order: ['s1', 'r1'] }]) {
      const md = await markdown(report({ findings: [suprimido, real], prioritization }))
      const start = md.indexOf('## 🎯 Ação Prioritária')
      const prioridade = md.slice(start, md.indexOf('## 🟠'))
      expect(prioridade).toContain('ACHADO REAL')
      expect(prioridade).not.toContain('FALSO POSITIVO')
      expect(md).not.toContain('## 🔴 CRÍTICO')
      expect(md).toMatch(/## 🔇 Suprimidos \(1\)[\s\S]*FALSO POSITIVO/)
    }
    expect(buildScorecard([suprimido, real]).find(r => r.id === 'A03')).toMatchObject({ count: 1, maxSeverity: 'high' })
  })

  it('sarif: marca suppressions só no suprimido', () => {
    const [s, r] = toSarif(report({ findings: [suprimido, real] })).runs[0].results
    expect(s.suppressions).toEqual([expect.objectContaining({ kind: 'external', status: 'accepted' })])
    expect(r.suppressions).toBeUndefined()
  })
})

describe('arquivos', () => {
  it('dois scans no mesmo segundo não se sobrescrevem', async () => {
    const a = await save(report({ runId: 'aaaaaaaa-1' }))
    const b = await save(report({ runId: 'bbbbbbbb-1' }))
    expect(a.mdPath).not.toBe(b.mdPath)
  })

  it.skipIf(process.platform === 'win32')('são gravados com 0600', async () => {
    const { mdPath, jsonPath, sarifPath } = await save(report({ runId: 'cccccccc-1' }))
    for (const p of [mdPath, jsonPath, sarifPath]) expect((await stat(p)).mode & 0o777).toBe(0o600)
  })
})

it('inconclusivo por falta de checks explica o motivo', async () => {
  const md = await markdown(report({ passed: false, verdict: 'inconclusive', checks: [check('A', 'skipped')] }))
  expect(md).toContain('nenhuma verificação rodou')
})
