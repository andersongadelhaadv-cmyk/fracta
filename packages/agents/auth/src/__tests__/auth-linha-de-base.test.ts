import { describe, it, expect, afterEach, vi } from 'vitest'
import { AuthAgent } from '../index.js'

const HTML = '<!doctype html><div id=root></div><script src=/app.js></script>'
const html = () => new Response(HTML, { status: 200, headers: { 'content-type': 'text/html' } })
const json = (b: string, status = 200) => new Response(b, { status, headers: { 'content-type': 'application/json' } })
const run = (fn: (path: string, method: string) => Response | Promise<Response>) => {
  vi.stubGlobal('fetch', async (u: string, i: { method: string }) => fn(new URL(u).pathname, i.method))
  return new AuthAgent().run({
    target: { name: 'd', url: 'http://x.test', stack: [], auth: { type: 'jwt', endpoint: '/api/login' } },
    depth: 'quick', agents: [], runId: 'r', startedAt: new Date(),
  })
}
afterEach(() => vi.unstubAllGlobals())

describe('AuthAgent — SPA e rate limit', () => {
  it('SPA que devolve index.html para tudo: nenhum endpoint desprotegido', async () => {
    const f = await run((_p, m) => (m === 'POST' ? json('{}', 429) : html()))
    expect(f).toEqual([])
  })
  it('SPA com UMA API realmente aberta: acusa só ela', async () => {
    const f = await run((p, m) => (m === 'POST' ? json('{}', 429) : p === '/api/users' ? json('[{"cpf":"x"}]') : html()))
    expect(new Set(f.map(x => x.endpoint))).toEqual(new Set(['/api/users']))
  })
  it.each([404, 500])('login respondendo %i → inconclusivo (info), não "rate limit ausente"', async (s) => {
    const f = await run((_p, m) => json('{}', m === 'POST' ? s : 401))
    expect(f.map(x => x.severity)).toEqual(['info'])
    expect(f[0].description).toContain(`HTTP ${s}`)
  })
  it('timeout → inconclusivo', async () => {
    const f = await run((_p, m) => { if (m === 'POST') throw new Error('abort'); return json('{}', 401) })
    expect(f.map(x => x.severity)).toEqual(['info'])
  })
  it.each([400, 401, 403, 422])('login recusando com %i sem nenhum 429 → high', async (s) => {
    const f = await run((_p, m) => json('{}', m === 'POST' ? s : 401))
    expect(f.map(x => x.severity)).toEqual(['high'])
  })
})
