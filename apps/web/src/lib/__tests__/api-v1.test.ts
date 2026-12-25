import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import type { PassiveScanResult } from '@fracta/web-scan'

process.env.FRACTA_WEB_DB = ':memory:'

const scan = vi.fn()
vi.mock('@fracta/web-scan', async (original) => ({
  ...(await original<typeof import('@fracta/web-scan')>()),
  PassiveScanner: class { scan = scan },
  // Sem DNS no teste; a recusa de endereço interno continua a real.
  validateScanUrl: async (input: string) => {
    const real = await original<typeof import('@fracta/web-scan')>()
    return real.validateScanUrl(input, { resolve: async () => ['93.184.216.34'] })
  },
}))

const { POST, OPTIONS } = await import('@/app/api/v1/scan/route')
const { GET } = await import('@/app/api/v1/reports/[id]/route')
const { POST: SITE_POST } = await import('@/app/api/scan/route')
const { openapi } = await import('@/lib/openapi')
const { rateKey } = await import('@/lib/client-ip')

let ip = 0
const call = (post: typeof POST, body: unknown, from = `10.0.0.${++ip}`) =>
  post(new NextRequest('https://fracta.pro/api/v1/scan', {
    method: 'POST', headers: { 'x-real-ip': from }, body: typeof body === 'string' ? body : JSON.stringify(body),
  }))

const finding = (severity: string, id: string) => ({
  id, severity, runId: 'interno', agent: 'interno', category: 'security', title: 't', description: 'd', recommendation: 'r', createdAt: new Date(),
})
const report = (url: string, over: Partial<PassiveScanResult> = {}) => ({
  url, findings: [finding('low', 'b'), finding('high', 'a')], grade: 'B', score: 77, verdict: 'ok',
  checks: [{ name: 'security-headers', status: 'ok' }], scannedAt: '2026-12-25T00:00:00.000Z', engine: 'x', ...over,
}) as unknown as PassiveScanResult

beforeEach(() => { scan.mockReset().mockImplementation(async (url: string) => report(url)) })

describe('POST /api/v1/scan', () => {
  it('devolve o relatório completo, igual ao contrato publicado', async () => {
    const res = await call(POST, { url: 'https://a.example.com/p?token=segredo#x' })
    const { cached, ...body } = await res.json()
    expect(res.status).toBe(200)
    expect(cached).toBe(false)
    expect(res.headers.get('cache-control')).toBe('no-store')
    expect(body.url).toBe('https://a.example.com/p')
    expect(body.reportUrl).toBe(`https://fracta.pro/r/${body.id}`)
    expect(body.findings.map((f: { id: string }) => f.id)).toEqual(['a', 'b'])
    const { Report, Finding } = openapi.components.schemas
    expect(Object.keys(body).sort()).toEqual([...Report.required].sort())
    expect(Object.keys(Report.properties).sort()).toEqual([...Report.required].sort())
    expect(Object.keys(body.findings[0]).sort()).toEqual([...Finding.required].sort())
    expect(JSON.stringify(body)).not.toContain('interno')

    const again = await (await call(POST, { url: 'https://a.example.com/p' })).json()
    expect(again).toEqual({ ...body, cached: true })
    expect(scan).toHaveBeenCalledTimes(1)

    const read = await GET(new Request('https://x.test'), { params: Promise.resolve({ id: body.id }) })
    expect(await read.json()).toEqual(body)
    expect(read.headers.get('x-robots-tag')).toBe('noindex')
  })

  it('inconclusivo vem sem nota e não é servido do cache', async () => {
    scan.mockImplementation(async (url: string) => report(url, { grade: null, score: null, verdict: 'inconclusive' }))
    for (const _ of [1, 2]) {
      expect(await (await call(POST, { url: 'https://fora.example.com' })).json()).toMatchObject({ grade: null, score: null, verdict: 'inconclusive', cached: false })
    }
  })

  it('qualquer origem lê, mas sem credenciais', async () => {
    const pre = OPTIONS()
    expect(pre.status).toBe(204)
    expect(pre.headers.get('access-control-allow-headers')).toBe('Content-Type')
    for (const h of [pre.headers, (await call(POST, {})).headers]) {
      expect(h.get('access-control-allow-origin')).toBe('*')
      expect(h.get('access-control-allow-credentials')).toBeNull()
    }
  })

  it.each([
    ['nada json', 'invalid_body'],
    [{}, 'missing_url'],
    [{ url: `https://x.test/${'a'.repeat(2048)}` }, 'url_too_long'],
    [{ url: 'http://127.0.0.1/' }, 'url_refused'],
    [{ url: 'http://[::1]/' }, 'url_refused'],
  ])('recusa %j com %s', async (body, code) => {
    const res = await call(POST, body)
    expect(res.status).toBe(400)
    expect((await res.json()).error.code).toBe(code)
    expect(scan).not.toHaveBeenCalled()
  })

  it('falha interna vira 502 genérico e não prende a vaga', async () => {
    scan.mockRejectedValue(new Error('detalhe interno'))
    for (let i = 0; i < 12; i++) {
      const res = await call(POST, { url: `https://q${i}.example.com` })
      expect(res.status).toBe(502)
      expect(await res.text()).not.toContain('detalhe interno')
    }
  })

  it('erro no banco vira 500 em JSON legível de qualquer origem', async () => {
    const store = (await import('@/lib/scan-store')).getStore()!
    const cache = vi.spyOn(store, 'getCachedEntry').mockImplementation(() => { throw new Error('database is locked') })
    const read = vi.spyOn(store, 'getByShareId').mockImplementation(() => { throw new Error('database is locked') })
    for (const res of [
      await call(POST, { url: 'https://db.example.com' }),
      await GET(new Request('https://x.test'), { params: Promise.resolve({ id: 'x' }) }),
    ]) {
      expect(res.status).toBe(500)
      expect(res.headers.get('access-control-allow-origin')).toBe('*')
      expect((await res.json()).error).toEqual({ code: 'internal_error', message: 'Erro interno. Tente novamente.' })
    }
    cache.mockRestore()
    read.mockRestore()
  })

  it('pedido recusado não grava no banco', async () => {
    const bump = vi.spyOn((await import('@/lib/scan-store')).getStore()!, 'bump')
    await call(POST, 'x')
    await call(POST, { url: 'http://127.0.0.1' })
    expect(bump).not.toHaveBeenCalled()
    bump.mockRestore()
  })

  it('limita por IP, com cabeçalhos de cota, junto com o formulário do site', async () => {
    const from = '10.9.9.9'
    const first = await call(POST, { url: 'https://cota.example.com' }, from)
    expect(first.headers.get('x-ratelimit-limit')).toBe('10')
    expect(first.headers.get('x-ratelimit-remaining')).toBe('9')
    for (let i = 0; i < 9; i++) await call(SITE_POST as typeof POST, { url: 'https://cota.example.com' }, from)
    const res = await call(POST, { url: 'https://cota.example.com' }, from)
    expect(res.status).toBe(429)
    expect((await res.json()).error.code).toBe('rate_limited')
    expect(Number(res.headers.get('retry-after'))).toBeGreaterThan(0)
    expect(res.headers.get('x-ratelimit-remaining')).toBe('0')
  })

  it('limita análises novas do mesmo site vindas de IPs diferentes', async () => {
    const codes: number[] = []
    for (let i = 0; i < 21; i++) codes.push((await call(POST, { url: `https://alvo.example.com/${i}` })).status)
    expect(codes.filter((c) => c === 200)).toHaveLength(20)
    expect(codes[20]).toBe(429)
    expect((await (await call(POST, { url: 'https://alvo.example.com/novo' })).json()).error.code).toBe('target_rate_limited')
    expect((await call(POST, { url: 'https://alvo.example.com./novo' })).status).toBe(429) // ponto final é o mesmo site
    expect((await call(POST, { url: 'https://alvo.example.com/0' })).status).toBe(200) // cache não conta
  })

  it('no máximo 10 análises ao mesmo tempo, somando site e API', async () => {
    let release = () => {}
    const gate = new Promise<void>((r) => { release = r })
    scan.mockImplementation(async (url: string) => { await gate; return report(url) })
    const running = Array.from({ length: 10 }, (_, i) => call((i % 2 ? POST : SITE_POST) as typeof POST, { url: `https://c${i}.example.com` }))
    await vi.waitFor(() => expect(scan).toHaveBeenCalledTimes(10))
    const extra = await call(POST, { url: 'https://c99.example.com' })
    expect(extra.status).toBe(503)
    expect(extra.headers.get('retry-after')).toBe('10')
    release()
    expect((await Promise.all(running)).every((r) => r.status === 200)).toBe(true)
  })
})

describe('contratos vizinhos', () => {
  it('/api/scan mantém o formato que o site e o CLAUDE.md usam', async () => {
    const ok = await (await call(SITE_POST as typeof POST, { url: 'https://site.example.com' })).json()
    expect(Object.keys(ok).sort()).toEqual(['grade', 'shareId', 'verdict'])
    const bad = await call(SITE_POST as typeof POST, { url: 'http://10.0.0.1' })
    expect(bad.status).toBe(400)
    expect((await bad.json()).error).toMatch(/^Recusado: /)
    expect(bad.headers.get('access-control-allow-origin')).toBeNull()
  })

  it('relatório inexistente é 404', async () => {
    const res = await GET(new Request('https://x.test'), { params: Promise.resolve({ id: 'nao-existe' }) })
    expect(res.status).toBe(404)
    expect((await res.json()).error.code).toBe('not_found')
  })
})

describe('rateKey', () => {
  it('agrupa IPv6 por /64 e mantém IPv4', () => {
    expect(rateKey('203.0.113.7')).toBe('203.0.113.7')
    expect(rateKey('::ffff:203.0.113.7')).toBe('203.0.113.7')
    expect(rateKey('2001:db8:1:2:3:4:5:6')).toBe('2001:db8:1:2::/64')
    expect(rateKey('2001:0DB8:1:2::9')).toBe('2001:db8:1:2::/64')
    expect(rateKey('2001:db8::1')).toBe('2001:db8:0:0::/64')
    expect(rateKey('2001:db8:1:3::1')).not.toBe(rateKey('2001:db8:1:2::1'))
    expect(rateKey('::ffff:cb00:7107')).toBe('203.0.113.7')
    expect(rateKey('0:0:0:0:0:ffff:203.0.113.7')).toBe('203.0.113.7')
    expect(rateKey('::1')).toBe('0:0:0:0::/64')
    expect(rateKey('unknown')).toBe('unknown')
  })
})
