import { describe, it, expect, afterEach, vi } from 'vitest'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { LlmEnricher } from '../index.js'
import type { AuditReport, Finding } from '@fracta/core'

const finding = (over: Partial<Finding> = {}): Finding => ({
  id: 'a', runId: 'r', agent: 'A', category: 'security', severity: 'high', title: 't', description: 'd',
  recommendation: 'x', createdAt: new Date(), ...over,
})
const report = (f: Finding) => ({ saas: 'Demo', findings: [f], resumo: { regressoes: 0 } }) as unknown as AuditReport
afterEach(() => { vi.restoreAllMocks(); vi.unstubAllEnvs() })

describe('LlmEnricher', () => {
  it('mascara dado pessoal e segredo antes de enviar, sem mudar os campos do prompt', async () => {
    let user = ''
    await new LlmEnricher({ client: { complete: async (i) => { user = i.user; return '{}' } } }).enrich(report(finding({
      title: 'conta fulana@exemplo.com',
      description: 'postgres://app:FICTICIA1@db e eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.abc',
      evidence: '{"cpf":"111.222.333-44","senha":"SENHA-FICTICIA-123"}',
    })))
    expect(user).not.toMatch(/fulana@|FICTICIA|eyJzdWIi|111\.222/)
    expect(user).toContain('"evidencia"')
    expect(user).toContain('[CPF]')
  })

  it('resposta cortada avisa sempre, mesmo sem verbose', async () => {
    const erro = vi.spyOn(console, 'error').mockImplementation(() => {})
    const r = report(finding())
    const out = await new LlmEnricher({ client: { complete: async () => ({ text: '{"order":["a"],"ratio', truncated: true }) } }).enrich(r)
    expect(out).toBe(r)
    expect(erro.mock.calls.flat().join()).toContain('limite de tokens')
  })

  it('o cliente Anthropic real sinaliza stop_reason=max_tokens', async () => {
    const srv = http.createServer((q, s) => {
      q.resume()
      s.writeHead(200, { 'content-type': 'application/json' })
      s.end(JSON.stringify({ id: 'm', type: 'message', role: 'assistant', model: 'x', content: [{ type: 'text', text: '{"order":' }], stop_reason: 'max_tokens', usage: { input_tokens: 1, output_tokens: 1 } }))
    })
    await new Promise<void>(ok => srv.listen(0, '127.0.0.1', ok))
    vi.stubEnv('ANTHROPIC_BASE_URL', `http://127.0.0.1:${(srv.address() as AddressInfo).port}`)
    const erro = vi.spyOn(console, 'error').mockImplementation(() => {})
    try {
      await new LlmEnricher({ apiKey: 'chave-ficticia' }).enrich(report(finding()))
      expect(erro.mock.calls.flat().join()).toContain('limite de tokens')
    } finally {
      srv.close()
    }
  })
})
