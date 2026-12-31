import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { PassiveScanner } from '../passive-scanner.js'
import type { ScanProgress } from '../types.js'

const server = http.createServer((req, res) => {
  if (req.url === '/503') { res.writeHead(503); res.end('fora'); return }
  res.writeHead(200, { 'content-type': 'text/html' })
  res.end('<html><body>oi</body></html>')
})
let base = ''
beforeAll(async () => {
  await new Promise<void>((ok) => server.listen(0, '127.0.0.1', ok))
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
})
afterAll(() => { server.close() })

const scanner = () => new PassiveScanner({ allowPrivateForTest: true })
const record = async (url: string) => {
  const events: ScanProgress[] = []
  const result = await scanner().scan(url, (e) => { events.push(e) })
  return { result, log: events.map((e) => `${e.stage}:${e.status}`) }
}

describe('progresso do scan', () => {
  it('avisa começo e fim de cada etapa, na ordem em que acontecem', async () => {
    const { log } = await record(base)
    expect(log).toEqual([
      'address:running', 'address:done',
      'email-dns:skipped', // IP não tem DNS de e-mail
      'page:running', 'page:done',
      'cookies-lgpd:running', 'cookies-lgpd:done',
      'headers:running', 'headers:done',
      'https:skipped', // só roda em produção
    ])
  })

  it.each(['/503', 'fechada'])('página que não foi lida não aparece como feita: %s', async (where) => {
    const { log, result } = await record(where === 'fechada' ? 'http://127.0.0.1:1' : base + where)
    expect(result.verdict).toBe('inconclusive')
    expect(log.filter((l) => l.endsWith(':done'))).toEqual(['address:done'])
    for (const stage of ['page', 'headers', 'https', 'cookies-lgpd', 'email-dns']) expect(log).toContain(`${stage}:skipped`)
  })

  it('observador que falha, na hora ou depois, não muda o resultado', async () => {
    const plain = await scanner().scan(base)
    const sync = await scanner().scan(base, () => { throw new Error('caiu') })
    const later = await scanner().scan(base, async () => { throw new Error('caiu depois') })
    for (const r of [sync, later]) {
      expect([r.grade, r.score, r.checks]).toEqual([plain.grade, plain.score, plain.checks])
    }
  })
})
