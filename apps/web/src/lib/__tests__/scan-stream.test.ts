import { beforeEach, describe, expect, it, vi } from 'vitest'
import { NextRequest } from 'next/server'
import type { ScanProgress } from '@fracta/web-scan'

process.env.FRACTA_WEB_DB = ':memory:'

type Observe = (e: ScanProgress) => void
const scan = vi.fn<(url: string, onProgress?: Observe) => Promise<unknown>>()
vi.mock('@fracta/web-scan', async (original) => ({
  ...(await original<typeof import('@fracta/web-scan')>()),
  PassiveScanner: class { scan = scan },
  createNetworkResolver: () => async () => ['93.184.216.34'],
}))

const { POST } = await import('@/app/api/scan/route')
const { NDJSON, readScanStream, stageSpeech } = await import('../scan-stream')

let ip = 0
const send = (url: unknown, accept?: string, from = `198.51.100.${++ip}`) => POST(new NextRequest('https://fracta.pro/api/scan', {
  method: 'POST', headers: { 'x-real-ip': from, ...(accept ? { accept } : {}) }, body: JSON.stringify({ url }),
}))
const report = (url: string) => ({ url, findings: [], grade: 'A', score: 100, verdict: 'ok', checks: [], scannedAt: '2026-12-30T00:00:00.000Z' })
const lines = async (res: Response) => (await res.text()).trim().split('\n').map((l) => JSON.parse(l))
const bytes = (...parts: Array<string | Uint8Array>) => new ReadableStream<Uint8Array>({
  start(c) { for (const p of parts) c.enqueue(typeof p === 'string' ? new TextEncoder().encode(p) : p); c.close() },
})

beforeEach(() => {
  scan.mockReset()
  scan.mockImplementation(async (url, on) => {
    on?.({ stage: 'address', status: 'running' })
    on?.({ stage: 'address', status: 'done' })
    await new Promise((r) => setTimeout(r, 5))
    on?.({ stage: 'page', status: 'skipped' })
    return report(url)
  })
})

describe('POST /api/scan com fluxo', () => {
  it('transmite as etapas na ordem e termina com o link', async () => {
    const res = await send('https://ordem.example.com', NDJSON)
    expect([res.status, res.headers.get('content-type'), res.headers.get('cache-control'), res.headers.get('x-accel-buffering')])
      .toEqual([200, 'application/x-ndjson; charset=utf-8', 'no-store, no-transform', 'no'])
    expect(await lines(res)).toEqual([
      { type: 'stage', stage: 'address', status: 'running' },
      { type: 'stage', stage: 'address', status: 'done' },
      { type: 'stage', stage: 'page', status: 'skipped' },
      { type: 'done', shareId: expect.any(String) },
    ])
  })

  it('a primeira etapa chega antes de a análise acabar', async () => {
    let release = () => {}
    scan.mockImplementation(async (url, on) => {
      on?.({ stage: 'address', status: 'running' })
      await new Promise<void>((r) => { release = r })
      return report(url)
    })
    const reader = (await send('https://vivo.example.com', NDJSON)).body!.getReader()
    expect(new TextDecoder().decode((await reader.read()).value)).toContain('"address"')
    release()
    expect(new TextDecoder().decode((await reader.read()).value)).toContain('"done"')
    expect((await reader.read()).done).toBe(true)
  })

  it('recusa antes da análise mantém status e JSON', async () => {
    for (const [url, status] of [['', 400], ['ftp://a.com', 400]] as const) {
      const [stream, plain] = [await send(url, NDJSON), await send(url)]
      expect(stream.status).toBe(status)
      expect(stream.headers.get('content-type')).toBe('application/json')
      expect(await stream.json()).toEqual(await plain.json())
    }
    expect(scan).not.toHaveBeenCalled()
  })

  it('cache vai direto em JSON, sem etapas', async () => {
    const first = await lines(await send('https://cache.example.com', NDJSON))
    const again = await send('https://cache.example.com', NDJSON)
    expect(again.headers.get('content-type')).toBe('application/json')
    expect(await again.json()).toEqual({ shareId: first.at(-1).shareId, grade: 'A', verdict: 'ok' })
    expect(scan).toHaveBeenCalledTimes(1)
  })

  it('erro no meio vira a última linha, sem detalhe interno', async () => {
    scan.mockImplementation(async (_url, on) => {
      on?.({ stage: 'address', status: 'running' })
      throw new Error('connect ECONNREFUSED 10.0.0.7:443')
    })
    const out = await lines(await send('https://meio.example.com', NDJSON))
    expect(out.at(-1)).toEqual({ type: 'error', error: 'Não foi possível concluir a análise. Tente novamente.' })
    expect(JSON.stringify(out)).not.toMatch(/10\.0\.0\.7|ECONN/)
  })

  it('visitante que sai não derruba a análise, e a vaga dele volta', async () => {
    const from = '203.0.113.77'
    const releases: Array<() => void> = []
    scan.mockImplementation(async (url, on) => {
      on?.({ stage: 'address', status: 'running' })
      await new Promise<void>((r) => { releases.push(r) })
      on?.({ stage: 'page', status: 'done' })
      return report(url)
    })
    for (const i of [1, 2, 3]) await (await send(`https://sai${i}.example.com`, NDJSON, from)).body!.cancel()
    expect((await send('https://sai4.example.com', NDJSON, from)).status).toBe(503)
    releases.forEach((r) => r())
    await new Promise((r) => setTimeout(r, 10))
    const next = send('https://sai5.example.com', NDJSON, from)
    await vi.waitFor(() => expect(releases).toHaveLength(4))
    releases[3]()
    expect((await lines(await next)).at(-1)).toMatchObject({ type: 'done' })
    // As análises abandonadas terminaram e ficaram guardadas.
    expect(await (await send('https://sai1.example.com')).json()).toMatchObject({ shareId: expect.any(String) })
  })

  it.each([undefined, '*/*', 'application/json'])('sem pedir o fluxo (Accept: %s), a resposta é a de sempre', async (accept) => {
    const res = await send(`https://puro${ip}.example.com`, accept)
    expect(res.status).toBe(200)
    expect([...res.headers.keys()]).toEqual(['content-type'])
    expect(res.headers.get('content-type')).toBe('application/json')
    expect(await res.json()).toEqual({ shareId: expect.any(String), grade: 'A', verdict: 'ok' })
  })
})

describe('leitura no navegador', () => {
  const stage = '{"type":"stage","stage":"page","status":"done"}\n'

  it('aceita tudo junto, picado no meio de um acento e sem quebra no fim', async () => {
    const seen: string[] = []
    const raw = new TextEncoder().encode('{"type":"error","error":"Não deu"}')
    const cut = raw.indexOf(0xc3) + 1
    expect(await readScanStream(bytes(stage + stage, raw.slice(0, cut), raw.slice(cut)), (e) => seen.push(e.stage))).toMatchObject({ error: 'Não deu' })
    expect(seen).toEqual(['page', 'page'])
  })

  it('fluxo que acaba sem a linha final é erro, não sucesso', async () => {
    await expect(readScanStream(bytes(stage), () => {})).rejects.toThrow()
  })

  it('leitor de tela ouve só o fim de cada etapa', () => {
    expect(stageSpeech({ stage: 'page', status: 'running' })).toBeNull()
    expect(stageSpeech({ stage: 'page', status: 'done' })).toBe('Página lida.')
    expect(stageSpeech({ stage: 'https', status: 'skipped' })).toBe('Conexão segura: não foi possível verificar.')
  })
})
