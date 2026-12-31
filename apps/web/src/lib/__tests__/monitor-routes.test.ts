import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import type { PassiveScanResult } from '@fracta/web-scan'

Object.assign(process.env, { FRACTA_WEB_DB: ':memory:', MONITOR_TOKEN: 'tok', RESEND_API_KEY: 'x', MONITOR_FROM: 'Fracta <a@fracta.test>' })

const scan = vi.fn()
const resolve = vi.fn(async () => ['93.184.216.34'])
vi.mock('@fracta/web-scan', async (original) => ({
  ...(await original<typeof import('@fracta/web-scan')>()),
  PassiveScanner: class { scan = scan },
  createNetworkResolver: () => resolve,
}))

const { POST: SUBSCRIBE } = await import('@/app/api/subscribe/route')
const { GET: CONFIRM_PAGE, POST: CONFIRM } = await import('@/app/api/subscribe/confirm/route')
const { GET: CANCEL_PAGE, POST: CANCEL } = await import('@/app/api/unsubscribe/route')
const { POST: MONITOR } = await import('@/app/api/monitor/run/route')
const { GET: HEALTH } = await import('@/app/api/health/route')
const { POST: SCAN } = await import('@/app/api/v1/scan/route')
const { getStore, whenFree } = await import('@/lib/scan-store')
const { SqliteScanStore } = await import('@fracta/web-scan')

const URL_ = 'https://alvo.example.com/'
const report = (grade: 'A' | 'F', url = URL_) => ({ url, findings: [], grade, score: 1, verdict: 'ok', checks: [], scannedAt: '' }) as PassiveScanResult

interface Mail { to: string; subject: string; text: string; headers?: Record<string, string> }
const mails: Mail[] = []
let resend: () => Promise<Response>
let ip = 0

beforeEach(() => {
  // Banco, tetos e estado de envio novos a cada teste.
  const g = globalThis as Record<string, unknown>
  g.__fractaStore = new SqliteScanStore(':memory:')
  g.__fractaConfirmFullUntil = g.__fractaConfirmMailDown = undefined
  process.env.MONITOR_DRY_RUN = '0'
  mails.length = 0
  resend = async () => new Response('{}')
  scan.mockReset().mockImplementation(async (url: string) => report('A', url))
  vi.stubGlobal('fetch', async (_url: string, init: { body: string }) => {
    const res = await resend()
    if (res.ok) mails.push(JSON.parse(init.body))
    return res
  })
})
afterEach(() => { vi.useRealTimers(); vi.unstubAllGlobals(); vi.restoreAllMocks() })

const post = (url: string, body?: unknown, headers: Record<string, string> = {}) => new NextRequest(url, {
  method: 'POST', headers: { 'x-real-ip': `10.1.${ip >> 8}.${ip++ & 255}`, ...headers }, body: body === undefined ? undefined : JSON.stringify(body),
})
const ask = async (email: string) => {
  const r = await SUBSCRIBE(post('https://f.test/api/subscribe', { email, url: URL_, consent: true }))
  return [r.status, await r.json()] as const
}
const monitor = async (auth = 'Bearer tok') => {
  const r = await MONITOR(post('https://f.test/api/monitor/run', undefined, auth ? { authorization: auth } : {}))
  return { status: r.status, ...(await r.json()) }
}
const link = (m: Mail) => /https:\/\/\S*token=[\w-]+/.exec(m.text)![0]
/** Assinante com referência A. */
const subscriber = (email: string, url = URL_) => {
  getStore()!.save(report('A', url))
  return getStore()!.confirmSubscription(getStore()!.requestSubscription(email, url, 'v1')!)!
}

describe('fluxo inteiro', () => {
  it('pedido → confirmação → piora → alerta → sem repetição → cancelamento', async () => {
    getStore()!.save(report('A'))
    expect(await ask('ana@ex.com')).toEqual([200, { ok: true }])
    const confirm = link(mails[0])

    expect(CONFIRM_PAGE().status).toBe(200)
    expect(getStore()!.listActiveSubscriptions()).toHaveLength(0)
    expect((await CONFIRM(post(confirm))).status).toBe(200)
    expect(getStore()!.listActiveSubscriptions()).toHaveLength(1)
    expect((await CONFIRM(post(confirm))).status).toBe(404)
    expect(mails).toHaveLength(2) // confirmação e boas-vindas

    expect(await monitor()).toEqual({ status: 200, ok: true, dryRun: false, checked: 1, regressed: 0, sent: 0, failed: [] })

    scan.mockImplementation(async (url: string) => report('F', url))
    resend = async () => new Response('{}', { status: 500 })
    expect(await monitor()).toMatchObject({ status: 502, ok: false, regressed: 1, sent: 0 })
    resend = async () => new Response('{}')
    expect(await monitor()).toMatchObject({ status: 200, regressed: 1, sent: 1 })
    expect(await monitor()).toMatchObject({ status: 200, regressed: 0, sent: 0 })
    expect(mails).toHaveLength(3)

    const cancel = mails[2].headers!['List-Unsubscribe'].slice(1, -1)
    expect(CANCEL_PAGE().status).toBe(200)
    expect(getStore()!.listActiveSubscriptions()).toHaveLength(1)
    expect((await CANCEL(post(cancel))).status).toBe(200)
    expect((await CANCEL(post(cancel))).status).toBe(404)
    expect(await monitor()).toMatchObject({ checked: 0, sent: 0 })
  })
})

describe('POST /api/subscribe: sem e-mail enviado não há pedido', () => {
  it('Resend fora não gasta a cota do destinatário nem responde ok', async () => {
    resend = async () => new Response('{}', { status: 500 })
    for (let i = 0; i < 4; i++) expect((await ask('bia@ex.com'))[0]).toBe(502)
    resend = async () => new Response('{}')
    expect((await ask('bia@ex.com'))[0]).toBe(200)
    expect(mails).toHaveLength(1)
  })

  it('com o envio fora ou o teto cheio, quem já assina recebe a mesma resposta', async () => {
    subscriber('ana@ex.com')
    expect(await ask('ana@ex.com')).toEqual([200, { ok: true }])
    resend = async () => new Response('{}', { status: 500 })
    const down = await ask('nova@ex.com')
    expect(await ask('ana@ex.com')).toEqual(down)

    resend = async () => new Response('{}')
    let last = await ask('p@ex.com')
    for (let i = 0; i < 60 && last[0] === 200; i++) last = await ask(`p${i}@ex.com`)
    expect(last[0]).toBe(503)
    expect(await ask('ana@ex.com')).toEqual(last)
    const request = vi.spyOn(getStore()!, 'requestSubscription')
    expect((await ask('outra@ex.com'))[0]).toBe(503)
    expect(request).not.toHaveBeenCalled()
  })
})

describe('POST /api/monitor/run', () => {
  it('sem token ou com token errado é 404 e não roda', async () => {
    subscriber('ana@ex.com')
    expect((await monitor('')).status).toBe(404)
    expect((await monitor('Bearer errado')).status).toBe(404)
    expect(scan).not.toHaveBeenCalled()
  })

  it('dry-run conta, não envia e não consome a regressão', async () => {
    subscriber('ana@ex.com')
    scan.mockImplementation(async (url: string) => report('F', url))
    process.env.MONITOR_DRY_RUN = '1'
    for (const _ of [1, 2]) expect(await monitor()).toMatchObject({ status: 200, dryRun: true, checked: 1, regressed: 1, sent: 0 })
    expect(mails).toHaveLength(0)
    process.env.MONITOR_DRY_RUN = '0'
    expect(await monitor()).toMatchObject({ sent: 1 })
  })

  it('dois disparos simultâneos fazem uma rodada e um e-mail', async () => {
    subscriber('ana@ex.com')
    scan.mockImplementation(async (url: string) => report('F', url))
    const [a, b] = await Promise.all([monitor(), monitor()])
    expect(a).toMatchObject({ status: 200, sent: 1 })
    expect(b).toEqual(a)
    expect(scan).toHaveBeenCalledTimes(1)
    expect(mails).toHaveLength(1)
  })

  it('rodada longa responde em 20 s com running e termina em segundo plano', async () => {
    subscriber('ana@ex.com')
    const saiu = subscriber('caio@ex.com', 'https://lento.example.com/')
    subscriber('bia@ex.com', 'https://lento.example.com/')
    let release = () => {}
    const gate = new Promise<void>((r) => { release = r })
    scan.mockImplementation(async (url: string) => { if (url.includes('lento')) await gate; return report('F', url) })
    vi.useFakeTimers()
    const first = monitor()
    await vi.advanceTimersByTimeAsync(20_000)
    expect(await first).toEqual({ status: 200, ok: true, running: true, dryRun: false, checked: 1, regressed: 1, sent: 1, failed: [] })
    vi.useRealTimers()

    getStore()!.unsubscribe(saiu.unsubToken) // cancelou com a rodada em curso
    const joined = monitor()
    release()
    expect(await joined).toMatchObject({ status: 200, checked: 3, sent: 2 })
    expect(mails.map((m) => m.to).sort()).toEqual(['ana@ex.com', 'bia@ex.com'])
  })

  it('falha interna vira 502, solta a trava e não registra e-mail', async () => {
    subscriber('ana@ex.com')
    const log = vi.spyOn(console, 'error').mockImplementation(() => {})
    vi.spyOn(getStore()!, 'save').mockImplementationOnce(() => { throw new Error('disk full') })
    expect(await monitor()).toMatchObject({ status: 502, ok: false, checked: 0 })
    expect(JSON.stringify(log.mock.calls)).not.toContain('ana@ex.com')
    expect(await monitor()).toMatchObject({ status: 200, checked: 1 })
  })
})

describe('falhas de infraestrutura', () => {
  it('DNS fora do ar é 503 com código próprio; host inexistente segue 400', async () => {
    const fail = (code: string) => resolve.mockRejectedValueOnce(Object.assign(new Error(code), { code }))
    const go = () => SCAN(post('https://f.test/api/v1/scan', { url: 'https://dns.example.com' }))
    fail('ESERVFAIL')
    const down = await go()
    expect([down.status, (await down.json()).error.code, down.headers.get('retry-after')]).toEqual([503, 'dns_unavailable', '30'])
    fail('ENOTFOUND')
    const nx = await go()
    expect([nx.status, (await nx.json()).error.code]).toEqual([400, 'url_refused'])
    fail('ETIMEOUT')
    expect((await ask('ana@ex.com'))[0]).toBe(503)
  })

  it('whenFree espera o banco destravar sem parar o processo, e desiste no prazo', async () => {
    const locked = () => { throw Object.assign(new Error('database is locked'), { errcode: 5 }) }
    let n = 0
    const waiting = whenFree(() => (++n < 3 ? locked() : 'gravou'))
    expect(HEALTH().status).toBe(200)
    expect(await waiting).toBe('gravou')
    await expect(whenFree(locked, 100)).rejects.toThrow('locked')
    await expect(whenFree(() => { throw new Error('outro') })).rejects.toThrow('outro')
  })
})
