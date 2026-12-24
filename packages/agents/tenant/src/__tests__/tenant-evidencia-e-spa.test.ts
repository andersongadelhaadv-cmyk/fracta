import { describe, it, expect, afterEach, vi } from 'vitest'
import { TenantAgent } from '../index.js'

const json = (b: string, status = 200) => new Response(b, { status, headers: { 'content-type': 'application/json' } })
const html = (extra = '') => new Response(`<!doctype html><div id=root></div>${extra}`, { status: 200, headers: { 'content-type': 'text/html' } })
const run = (fn: (p: string) => Response, login = true) => {
  vi.stubGlobal('fetch', async (u: string) => fn(new URL(u).pathname))
  return new TenantAgent().run({
    target: { name: 'd', url: 'http://x.test', stack: [], ...(login ? { auth: { type: 'jwt' as const, endpoint: '/login', credentials: { email: 'a@x', password: 'p' } } } : {}) },
    depth: 'full', agents: [], runId: 'r', startedAt: new Date(),
  })
}
afterEach(() => vi.unstubAllGlobals())

describe('TenantAgent', () => {
  it('SPA autenticada: index.html em toda rota não gera achado', async () => {
    expect(await run(p => (p === '/login' ? json('{"token":"t"}') : html()))).toEqual([])
  })
  it('evidência não copia o corpo da resposta', async () => {
    const f = await run(p => (p === '/api/tenants' ? json('[{"nome":"Fulano","cpf":"111.222.333-44"}]') : json('{}', 404)), false)
    const hit = f.find(x => x.endpoint === '/api/tenants')
    expect(hit?.evidence).toContain('chaves: nome, cpf')
    expect(JSON.stringify(f)).not.toMatch(/Fulano|111\.222/)
  })
  it('login configurado que falha e nada exposto → skip degradado', async () => {
    await expect(run(() => json('{}', 401))).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  })
  it('login falha mas há rota exposta → mantém o achado e avisa que o isolamento não foi testado', async () => {
    const f = await run(p => (p === '/api/admin' ? json('{"usuarios":[1,2,3]}') : json('{}', 401)))
    expect(f.map(x => x.severity).sort()).toEqual(['high', 'info'])
    expect(f.find(x => x.severity === 'info')?.title).toMatch(/isolamento NÃO testado/)
  })
})
