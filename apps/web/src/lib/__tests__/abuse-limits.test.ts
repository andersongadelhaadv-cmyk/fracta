import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'

process.env.FRACTA_WEB_DB = ':memory:'

const scan = vi.fn()
vi.mock('@fracta/web-scan', async (original) => ({
  ...(await original<typeof import('@fracta/web-scan')>()),
  PassiveScanner: class { scan = scan },
  createNetworkResolver: () => async () => ['93.184.216.34'],
}))
const sendEmail = vi.fn(async () => {})
vi.mock('@/lib/mailer', () => ({ emailEnabled: () => true, sendEmail }))

const { POST: SCAN } = await import('@/app/api/v1/scan/route')
const { POST: SUBSCRIBE } = await import('@/app/api/subscribe/route')

const send = (post: typeof SCAN, body: unknown, from: string) => post(new NextRequest('https://fracta.pro/x', {
  method: 'POST', headers: { 'x-real-ip': from }, body: JSON.stringify(body),
}))
const report = (url: string) => ({ url, findings: [], grade: 'A', score: 100, verdict: 'ok', checks: [], scannedAt: '2026-12-30T00:00:00.000Z' })

beforeEach(() => { scan.mockReset(); sendEmail.mockClear() })

it('um IP não ocupa todas as vagas, e a vaga volta quando a análise acaba', async () => {
  let release = () => {}
  const gate = new Promise<void>((r) => { release = r })
  scan.mockImplementation(async (url: string) => { await gate; return report(url) })
  const mine = [1, 2, 3].map((i) => send(SCAN, { url: `https://m${i}.example.com` }, '198.51.100.1'))
  await vi.waitFor(() => expect(scan).toHaveBeenCalledTimes(3))
  const extra = await send(SCAN, { url: 'https://m4.example.com' }, '198.51.100.1')
  expect([extra.status, (await extra.json()).error.code]).toEqual([503, 'busy'])
  const other = send(SCAN, { url: 'https://o.example.com' }, '198.51.100.2')
  await vi.waitFor(() => expect(scan).toHaveBeenCalledTimes(4))
  release()
  expect((await Promise.all([...mine, other])).map((r) => r.status)).toEqual([200, 200, 200, 200])
  expect((await send(SCAN, { url: 'https://m5.example.com' }, '198.51.100.1')).status).toBe(200)
})

describe('POST /api/subscribe', () => {
  const ask = (email: string, from: string) => send(SUBSCRIBE as typeof SCAN, { email, url: 'https://a.example.com', consent: true }, from)

  it.each(['a1<vitima@exemplo.com>', 'x@y.com,vitima@exemplo.com', '"v"@exemplo.com', 'a@b@c.com'])('recusa %s', async (email) => {
    expect((await ask(email, '198.51.100.9')).status).toBe(400)
    expect(sendEmail).not.toHaveBeenCalled()
  })

  it('um IP repetindo pedidos para no limite dele e não fecha o cadastro dos outros', async () => {
    const mine: number[] = []
    for (let i = 0; i < 7; i++) mine.push((await ask('repetido@exemplo.com', '198.51.100.50')).status)
    expect(mine).toEqual([200, 200, 200, 200, 200, 429, 429])
    expect(sendEmail).toHaveBeenCalledTimes(3) // limite por destinatário; os outros não gastam o teto global
    expect((await ask('outra@exemplo.com', '198.51.100.51')).status).toBe(200)
  })

  it('aceita endereços comuns e para no teto global de envios', async () => {
    const status: number[] = []
    for (let i = 0; i < 57; i++) status.push((await ask(`p.${i}+x_y-z@sub.exemplo.com.br`, `203.0.113.${i}`)).status)
    expect(status.slice(0, 56).every((s) => s === 200)).toBe(true)
    expect(status[56]).toBe(503)
    expect(sendEmail).toHaveBeenCalledTimes(56) // 60 com os 4 do teste anterior
  })
})
