import { describe, it, expect } from 'vitest'
import { SemgrepAgent, interpretSemgrep, type SemgrepRawResult } from '../index.js'
import type { ScanScope } from '@fracta/core'

const scope: ScanScope = {
  target: { name: 'demo', url: 'file://local', stack: [], repoPath: '/repo' },
  depth: 'full', agents: ['SEMGREP Agent'], runId: 'run-1', startedAt: new Date(),
}
const hit: SemgrepRawResult = { check_id: 'a.b', path: 'x.ts', start: { line: 1 }, extra: { severity: 'ERROR' } }
const saida = (results: unknown[], errors: unknown[] = []) => JSON.stringify({ results, errors })

describe('interpretSemgrep — falha do semgrep nunca é "limpo"', () => {
  it('exit code de falha com results vazio → error', () => {
    const out = interpretSemgrep({ code: 7, stdout: saida([], [{ level: 'error', message: 'config download failed' }]), stderr: '' })
    expect(out.kind).toBe('error')
    if (out.kind === 'error') expect(out.reason).toContain('config download failed')
    expect(interpretSemgrep({ code: 2, stdout: saida([]), stderr: '' }).kind).toBe('error')
  })
  it('falha com achados: entrega os achados e marca análise parcial', () => {
    const out = interpretSemgrep({ code: 2, stdout: saida([hit]), stderr: '' })
    expect(out).toMatchObject({ kind: 'findings', results: [hit] })
    expect(out.kind === 'findings' && out.partial).toBeTruthy()
  })
  it('aviso por arquivo (level warn) com code 0 → parcial, não limpo', () => {
    const out = interpretSemgrep({ code: 0, stdout: saida([], [{ level: 'warn', message: 'Syntax error' }]), stderr: '' })
    expect(out.kind === 'findings' && out.partial).toContain('Syntax error')
  })
  it('code 0 sem JSON → error', () => {
    expect(interpretSemgrep({ code: 0, stdout: '', stderr: '' }).kind).toBe('error')
  })
  it('o agente transforma análise parcial em aviso info', async () => {
    const f = await new SemgrepAgent(async () => ({ results: [hit], partial: 'code 2' })).run(scope)
    expect(f.map(x => x.severity)).toEqual(['high', 'info'])
  })
  it('binário ausente → skip DEGRADADO', async () => {
    const path = process.env.PATH
    process.env.PATH = '/caminho-inexistente'
    try {
      await expect(new SemgrepAgent().run(scope)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
    } finally {
      process.env.PATH = path
    }
  })
})
