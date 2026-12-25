import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { mkdir, mkdtemp, rm } from 'node:fs/promises'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { AuditReport, CheckResult, Finding } from '@fracta/core'
import { scanSummary } from '../scan-format.js'
import { repoScanName } from '../target-resolver.js'

const check = (agent: string, status: CheckResult['status'], motivo?: string, degraded?: boolean): CheckResult =>
  ({ agent, camada: 'security', status, motivo, degraded, durationMs: 1, findings: [] })
const report = (over: Partial<AuditReport>) => ({ findings: [], checks: [], passed: true, verdict: 'passed', ...over }) as unknown as AuditReport

describe('scanSummary', () => {
  it('cita pulados e com erro, com o motivo', () => {
    const txt = scanSummary(report({
      checks: [check('A', 'ok'), check('B', 'skipped', 'sem repoPath'), check('C', 'error', 'timeout')],
      passed: false, verdict: 'inconclusive',
    }))
    expect(txt).toMatch(/INCONCLUSIVO/)
    expect(txt).toContain('- B (pulado): sem repoPath')
    expect(txt).toContain('- C (erro): timeout')
    expect(txt).not.toContain('- A')
  })

  it('capacidade faltando → PASSOU COM RESSALVAS', () => {
    expect(scanSummary(report({ checks: [check('A', 'ok'), check('S', 'skipped', 'gitleaks ausente', true)] }))).toMatch(/PASSOU COM RESSALVAS/)
  })

  it('suprimido não conta como confirmado', () => {
    const f = { severity: 'high', status: 'suppressed' } as Finding
    expect(scanSummary(report({ findings: [f], checks: [check('A', 'ok')] }))).toContain('0 high')
  })
})

describe('repoScanName', () => {
  let dir: string
  beforeAll(async () => {
    dir = await mkdtemp(join(tmpdir(), 'fracta-name-'))
    for (const d of ['x/app', 'y/app']) await mkdir(join(dir, d), { recursive: true })
  })
  afterAll(async () => { await rm(dir, { recursive: true, force: true }) })

  it('é estável por caminho e distingue repositórios de mesmo nome', () => {
    expect(repoScanName(join(dir, 'x/app'))).toBe(repoScanName(join(dir, 'x/../x/app/')))
    expect(repoScanName(join(dir, 'x/app'))).not.toBe(repoScanName(join(dir, 'y/app')))
    expect(repoScanName(join(dir, 'x/app'))).toMatch(/^repo-scan-app-[0-9a-f]{8}$/)
  })
})
