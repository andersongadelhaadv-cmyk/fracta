import { describe, it, expect, afterEach, vi } from 'vitest'
import { IdorAgent } from '../index.js'
import { evaluateCrossTenant } from '../cross-tenant.js'
import type { TargetAuth, TargetCrossTenant } from '@fracta/core'

const CORPO = '{"nome":"Fulano Ficticio","cpf":"111.222.333-44","senha":"SENHA-FICTICIA-123"}'
const json = (b: string, status = 200) => new Response(b, { status, headers: { 'content-type': 'application/json' } })
const html = () => new Response('<!doctype html><div id=root></div>', { status: 200, headers: { 'content-type': 'text/html' } })
const creds = { email: 'a@x', password: 'p' }
const run = (fn: (p: string) => Response, auth: TargetAuth = { type: 'jwt' }, crossTenant?: TargetCrossTenant) => {
  vi.stubGlobal('fetch', async (u: string) => fn(new URL(u).pathname))
  return new IdorAgent().run({
    target: { name: 'd', url: 'http://x.test', stack: [], auth, crossTenant },
    depth: 'quick', agents: [], runId: 'r', startedAt: new Date(),
  })
}
const semDado = (x: unknown) => expect(JSON.stringify(x)).not.toMatch(/Fulano|111\.222|SENHA-FICTICIA/)
afterEach(() => vi.unstubAllGlobals())

describe('IDOR — LGPD: evidência sem o corpo', () => {
  it('guarda status, tamanho e nomes de chaves', async () => {
    const f = await run(p => (p.startsWith('/api/users/') && !p.includes('inexistente') ? json(CORPO) : json('{}', 404)))
    const hit = f.find(x => x.severity === 'critical')
    expect(hit?.evidence).toContain('HTTP 200')
    expect(hit?.evidence).toContain('chaves: nome, cpf, senha')
    semDado(f)
  })
  it('cross-tenant confirmado também não copia o corpo', () => {
    const f = evaluateCrossTenant({ saas: 'd', runId: 'r', probes: [
      { resource: '/r', tenantBStatus: 200, tenantAStatus: 200, tenantABytes: CORPO.length, tenantABody: CORPO },
    ] })
    expect(f[0].severity).toBe('critical')
    expect(f[0].evidence).toContain('chaves: nome')
    semDado(f)
  })
})

describe('IDOR — SPA', () => {
  it('index.html em toda rota não é IDOR nem enumeração', async () => {
    expect(await run(() => html())).toEqual([])
  })
  it('cross-tenant: index.html para A e B é inconclusivo, não vazamento confirmado', async () => {
    const f = await run(p => (p === '/login' ? json('{"token":"t"}') : html()),
      { type: 'jwt', endpoint: '/login', credentials: creds }, { credentials: creds, ownedResources: ['/processos/42'] })
    expect(f.map(x => x.severity)).toEqual(['info'])
    expect(f[0].title).toMatch(/inconclusivo/)
  })
})

describe('IDOR — isolamento só com negação explícita', () => {
  const avaliar = (...status: number[]) => evaluateCrossTenant({ saas: 'd', runId: 'r', probes: status.map((s, i) =>
    ({ resource: `/r${i}`, tenantBStatus: 200, tenantAStatus: s, tenantABytes: 900 })) })
  it.each([0, 429, 500, 503])('A com status %i → inconclusivo', (s) => {
    expect(avaliar(s)[0].title).toMatch(/inconclusivo/)
    expect(avaliar(403, s)[0].title).toMatch(/inconclusivo/)
  })
  it.each([401, 403, 404])('A com status %i → isolamento confirmado', (s) => {
    expect(avaliar(s)[0].title).toMatch(/Isolamento multi-tenant confirmado/)
  })
})

it('login configurado que falha → skip degradado, sem teste anônimo e sem o corpo da resposta', async () => {
  const chamadas: string[] = []
  const p = run((path) => { chamadas.push(path); return json(CORPO, 401) }, { type: 'jwt', endpoint: '/login', credentials: creds })
  await expect(p).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  await p.catch((e: Error) => { expect(e.message).toContain('HTTP 401'); semDado(e.message) })
  expect(chamadas).toEqual(['/login'])
})
