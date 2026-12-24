import { describe, it, expect, vi, afterEach } from 'vitest'
import { FractaOrchestrator, type OrchestratorOptions } from '../orchestrator.js'
import { assertUsableTarget } from '../target-validation.js'
import { SkippedCheck } from '../types.js'
import type { Finding, FindingStore, SecurityAgent, Severity, Target, TargetHealth } from '../types.js'

const HEALTHY = async (): Promise<TargetHealth> => ({ repoAccessible: true, status: 'healthy' })
const orch = (opts: OrchestratorOptions = {}) => new FractaOrchestrator({ healthCheck: HEALTHY, log: () => {}, ...opts })
const target: Target = { name: 'demo', url: 'http://example.test', stack: [] }

const finding = (id: string, agent: string, severity: Severity = 'high'): Finding => ({
  id, runId: 'r', agent, category: 'security', severity, title: id, description: 'd', recommendation: 'r', createdAt: new Date(),
})
const agent = (name: string, run: SecurityAgent['run'] = async () => []): SecurityAgent =>
  ({ name, category: 'security', concurrency: 1, timeoutMs: 1_000, run })

afterEach(() => { vi.restoreAllMocks() })

describe('configuração desconhecida é erro, nunca verde', () => {
  it('nome de agente desconhecido → erro que lista os disponíveis', async () => {
    const o = orch().registerAgent(agent('HEADERS Agent'))
    await expect(o.scan({ ...target, agents: ['HEADER Agent'] })).rejects.toThrow(/HEADER Agent.*HEADERS Agent/s)
  })

  it('um nome certo não esconde o outro errado', async () => {
    const o = orch().registerAgent(agent('HEADERS Agent'))
    await expect(o.scan({ ...target, agents: ['HEADERS Agent', 'AUTH'] })).rejects.toThrow(/"AUTH"/)
  })

  it('nome de agente ignora maiúsculas', async () => {
    const run = vi.fn(async () => [])
    const report = await orch().registerAgents([agent('HEADERS Agent', run), agent('B')]).scan({ ...target, agents: ['headers agent'] })
    expect(run).toHaveBeenCalledOnce()
    expect(report.checks).toHaveLength(1)
  })

  it('failOn desconhecido → erro; maiúsculas são normalizadas', async () => {
    expect(() => orch({ failOn: ['hihg' as Severity] })).toThrow(/hihg/)
    const o = orch({ failOn: ['CRITICAL' as Severity] }).registerAgent(agent('A', async () => [finding('x', 'A', 'critical')]))
    expect((await o.scan(target)).verdict).toBe('failed')
  })

  it('severityThreshold desconhecido no targets.yaml → erro', () => {
    expect(() => assertUsableTarget({ ...target, config: { severityThreshold: 'hihg' as Severity } })).toThrow(/severityThreshold/)
  })
})

describe('zero checks em ok nunca é passed', () => {
  it('todos pulados → inconclusive', async () => {
    const report = await orch().registerAgent(agent('A', async () => { throw new SkippedCheck('sem repo') })).scan(target)
    expect(report.verdict).toBe('inconclusive')
    expect(report.passed).toBe(false)
  })

  it('nenhum agente registrado → inconclusive', async () => {
    expect((await orch().scan(target)).verdict).toBe('inconclusive')
  })
})

describe('supressão e estado entre execuções', () => {
  const suppressing: Target = { ...target, config: { suppressions: ['x'] } }

  it('supressão vale sem store', async () => {
    const report = await orch().registerAgent(agent('A', async () => [finding('x', 'A')])).scan(suppressing)
    expect(report.findings[0].status).toBe('suppressed')
    expect(report.summary.high).toBe(0)
    expect(report.passed).toBe(true)
  })

  it('supressão vale quando o store falha', async () => {
    const store: FindingStore = { applyStatus: () => { throw new Error('disco cheio') }, recordRun: () => {} }
    const report = await orch({ store }).registerAgent(agent('A', async () => [finding('x', 'A')])).scan(suppressing)
    expect(report.passed).toBe(true)
  })

  it('informa ao store só os agentes que terminaram ok; nenhum se o alvo está fora do ar', async () => {
    const applyStatus = vi.fn((_s: string, f: Finding[]) => f)
    const store: FindingStore = { applyStatus, recordRun: () => {} }
    const agents = [
      agent('OK'),
      agent('PULADO', async () => { throw new SkippedCheck('x') }),
      agent('ERRO', async () => { throw new Error('x') }),
    ]
    await orch({ store }).registerAgents(agents).scan(target)
    expect(applyStatus.mock.calls.at(-1)).toEqual(['demo', [], [], ['OK']])

    const down = async (): Promise<TargetHealth> => ({ repoAccessible: true, stagingResponding: false, status: 'unreachable' })
    await orch({ store, healthCheck: down }).registerAgents(agents).scan(target)
    expect(applyStatus.mock.calls.at(-1)).toEqual(['demo', [], [], []])
  })
})

describe('log injetável', () => {
  it('com log injetado, nada vai para console.log', async () => {
    const out = vi.spyOn(console, 'log').mockImplementation(() => {})
    const lines: string[] = []
    await orch({ log: l => { lines.push(l) }, verbose: true }).registerAgent(agent('A')).scan(target)
    expect(out).not.toHaveBeenCalled()
    expect(lines.join('\n')).toContain('demo')
  })
})
