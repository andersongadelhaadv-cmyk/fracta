import { createSocket, type Socket } from 'node:dgram'
import { afterEach, describe, expect, it } from 'vitest'
import { lookup } from 'node:dns/promises'
import { createNetworkResolver } from '../network-resolver.js'
import { makeValidatingLookup } from '../safe-fetch.js'
import { PassiveScanner } from '../passive-scanner.js'

const sockets: Socket[] = []
afterEach(() => { for (const s of sockets.splice(0)) s.close() })

/** Servidor DNS mínimo: `answer` devolve o IPv4 do nome, ou null para nunca responder. */
async function dnsServer(answer: (name: string, type: number) => string | null | 'vazio'): Promise<string> {
  const s = createSocket('udp4')
  sockets.push(s)
  s.on('message', (q, from) => {
    const labels: string[] = []
    let i = 12
    while (q[i] !== 0) { labels.push(q.toString('latin1', i + 1, i + 1 + q[i])); i += q[i] + 1 }
    const ip = answer(labels.join('.').toLowerCase(), q.readUInt16BE(i + 1))
    if (ip === null) return
    const head = Buffer.from(q.subarray(0, 12))
    head.writeUInt16BE(0x8180, 2)
    head.writeUInt16BE(ip === 'vazio' ? 0 : 1, 6)
    head.writeUInt16BE(0, 10)
    const rr = ip === 'vazio' ? Buffer.alloc(0) : Buffer.from([0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4, ...ip.split('.').map(Number)])
    s.send(Buffer.concat([head, q.subarray(12, i + 5), rr]), from.port, from.address)
  })
  await new Promise<void>((r) => s.bind(0, '127.0.0.1', r))
  return `127.0.0.1:${s.address().port}`
}

describe('createNetworkResolver', () => {
  it('nomes que nunca respondem não atrasam os outros e são abandonados no prazo', async () => {
    const server = await dnsServer((name, type) => name === 'bom.test' ? (type === 1 ? '93.184.216.34' : 'vazio') : null)
    const resolve = createNetworkResolver({ servers: [server], timeoutMs: 1_000 })
    const start = performance.now()
    const stuck = Array.from({ length: 40 }, (_, i) => resolve(`lento${i}.test`).then(() => 'ok', () => 'desistiu'))
    expect(await resolve('bom.test')).toEqual(['93.184.216.34'])
    await lookup('localhost') // a fila de threads do Node segue livre
    expect(performance.now() - start).toBeLessThan(800)
    expect(new Set(await Promise.all(stuck))).toEqual(new Set(['desistiu']))
    expect(performance.now() - start).toBeLessThan(3_000)
  })

  it('AAAA mudo não segura um site que tem IPv4', async () => {
    const server = await dnsServer((_n, type) => (type === 1 ? '93.184.216.34' : null))
    const start = performance.now()
    expect(await createNetworkResolver({ servers: [server] })('site.test')).toEqual(['93.184.216.34'])
    expect(performance.now() - start).toBeLessThan(1_500)
  })

  it('IP literal volta como está, sem consulta', async () => {
    expect(await createNetworkResolver({ servers: ['127.0.0.1:1'] })('8.8.8.8')).toEqual(['8.8.8.8'])
  })
})

describe('makeValidatingLookup com resolvedor próprio', () => {
  const call = (ips: string[], options: object) => new Promise<unknown[]>((done) => {
    makeValidatingLookup(false, async () => ips)('x.test', options, (...args) => done(args))
  })
  it('recusa nome que resolve para dentro, mesmo misturado com um público', async () => {
    const [err] = await call(['93.184.216.34', '10.0.0.5'], { all: true })
    expect((err as NodeJS.ErrnoException).code).toBe('ESSRFBLOCKED')
  })
  it('entrega nos dois formatos que o Node pede', async () => {
    const v6 = '2606:4700:4700::1111'
    expect(await call(['8.8.8.8', v6], { all: true })).toEqual([null, [{ address: '8.8.8.8', family: 4 }, { address: v6, family: 6 }], undefined])
    expect(await call(['8.8.8.8', v6], { family: 6 })).toEqual([null, v6, 6])
    expect(((await call(['8.8.8.8'], { family: 6 }))[0] as NodeJS.ErrnoException).code).toBe('ENOTFOUND')
  })
})

it('PassiveScanner usa o resolvedor recebido, na validação e na conexão', async () => {
  const asked: string[] = []
  const scanner = new PassiveScanner({ resolve: async (h) => { asked.push(h); return asked.length === 1 ? ['93.184.216.34'] : ['10.0.0.5'] } })
  const r = await scanner.scan('https://troca.test') // público na checagem, interno ao conectar
  expect(r.verdict).toBe('inconclusive')
  expect(asked.length).toBeGreaterThan(1)
}, 20_000)
