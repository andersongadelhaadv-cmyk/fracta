import { describe, it, expect, afterEach, vi } from 'vitest'
import { HeadersAgent } from '../index.js'

const BOM: Record<string, string> = {
  'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()',
  'content-security-policy': "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'",
}
const scan = (over: Record<string, string | undefined>, cors?: (origin: string) => Record<string, string>, status = 200) => {
  vi.stubGlobal('fetch', async (_u: string, init: { headers: Record<string, string> }) => {
    const h = Object.fromEntries(Object.entries({ ...BOM, ...over }).filter(([, v]) => v !== undefined)) as Record<string, string>
    const origin = init.headers.Origin
    return new Response('<html></html>', { status, headers: { ...h, ...(origin && cors ? cors(origin) : {}) } })
  })
  return new HeadersAgent().run({
    target: { name: 'd', url: 'https://alvo.com.br', stack: [] }, depth: 'quick', agents: [], runId: 'r', startedAt: new Date(),
  })
}
afterEach(() => vi.unstubAllGlobals())

describe('HSTS', () => {
  const hsts = 'strict-transport-security'
  it.each(['max-age=0', 'max-age=abc', 'includeSubDomains', 'max-age=0, max-age=31536000'])('%s vale como ausente (high)', async (v) => {
    const f = await scan({ [hsts]: v })
    expect(f).toHaveLength(1)
    expect(f[0]).toMatchObject({ severity: 'high', title: `Security header inválido ou fraco: ${hsts}` })
    expect(f[0].description).not.toMatch(/ausente/)
  })
  it('max-age menor que 180 dias → medium', async () => {
    expect((await scan({ [hsts]: 'max-age=86400' })).map(f => f.severity)).toEqual(['medium'])
  })
  it.each(['Max-Age=15552000', 'max-age="31536000"; preload', 'includeSubDomains; max-age=31536000'])('%s é válido', async (v) => {
    expect(await scan({ [hsts]: v })).toEqual([])
  })
})

describe('Referrer-Policy e X-Frame-Options', () => {
  it.each(['unsafe-url', 'no-referrer-when-downgrade', 'nada', 'strict-origin, unsafe-url'])('Referrer-Policy %s → low', async (v) => {
    expect((await scan({ 'referrer-policy': v })).map(f => f.severity)).toEqual(['low'])
  })
  it('vale o último token reconhecido', async () => {
    expect(await scan({ 'referrer-policy': 'unsafe-url, strict-origin, futuro' })).toEqual([])
  })
  it('X-Frame-Options é dispensado por frame-ancestors restritivo, e só por ele', async () => {
    expect(await scan({ 'x-frame-options': undefined })).toEqual([])
    const f = await scan({ 'x-frame-options': undefined, 'content-security-policy': BOM['content-security-policy'].replace("frame-ancestors 'none'", 'frame-ancestors *') })
    expect(f.some(x => x.title === 'Security header ausente: x-frame-options')).toBe(true)
  })
})

it('5xx não é avaliado como se fosse a página', async () => {
  await expect(scan({}, undefined, 503)).rejects.toMatchObject({ name: 'SkippedCheck', degraded: true })
  await expect(scan({}, undefined, 404)).resolves.toEqual([])
})

describe('CORS', () => {
  const reflect = (creds: boolean, ok: (o: string) => boolean) => (o: string): Record<string, string> =>
    ok(o) ? { 'access-control-allow-origin': o, ...(creds ? { 'access-control-allow-credentials': 'true' } : {}) } : {}
  it('reflete qualquer origem com credenciais → um único high', async () => {
    expect(await scan({}, reflect(true, () => true))).toMatchObject([{ severity: 'high', title: 'CORS reflete origem arbitrária com credenciais' }])
  })
  it('reflete sem credenciais → low', async () => {
    expect((await scan({}, reflect(false, () => true))).map(f => f.severity)).toEqual(['low'])
  })
  it('aceita null com credenciais → high; sem credenciais → nada', async () => {
    expect((await scan({}, reflect(true, o => o === 'null'))).map(f => f.severity)).toEqual(['high'])
    expect(await scan({}, reflect(false, o => o === 'null'))).toEqual([])
  })
  it('sonda https://<alvo>.evil.com (validação por prefixo)', async () => {
    const f = await scan({}, reflect(true, o => o.startsWith('https://alvo.com.br')))
    expect(f).toMatchObject([{ severity: 'high' }])
    expect(f[0].evidence).toContain('https://alvo.com.br.evil.com')
  })
})
