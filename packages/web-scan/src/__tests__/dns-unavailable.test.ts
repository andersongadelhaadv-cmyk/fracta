import { createSocket } from 'node:dgram'
import { afterEach, describe, expect, it } from 'vitest'
import { createNetworkResolver } from '../network-resolver.js'
import { validateScanUrl } from '../ssrf-guard.js'
import { SsrfError } from '../types.js'

const code = async (resolve: () => Promise<string[]>) => {
  const e = await validateScanUrl('https://alvo.test', { resolve }).then(() => null, (x: unknown) => x)
  expect(e).toBeInstanceOf(SsrfError) // toda falha continua sendo recusa
  return (e as { code?: string }).code
}
const fail = (c: string) => async (): Promise<string[]> => { throw Object.assign(new Error(c), { code: c }) }

describe('DNS fora do ar não é "host não existe"', () => {
  it.each(['ETIMEOUT', 'ESERVFAIL', 'EREFUSED', 'ECONNREFUSED', 'ECANCELLED', 'EAI_AGAIN'])('%s é indisponibilidade', async (c) => {
    expect(await code(fail(c))).toBe('dns_unavailable')
  })
  it.each(['ENOTFOUND', 'ENODATA', 'EBADNAME'])('%s é recusa comum', async (c) => {
    expect(await code(fail(c))).toBeUndefined()
  })
  it('endereço interno é recusa comum', async () => {
    expect(await code(async () => ['10.0.0.1'])).toBeUndefined()
  })
})

describe('createNetworkResolver: servidor DNS real de teste', () => {
  let close = () => {}
  afterEach(() => close())

  /** Responde com o rcode dado por tipo de consulta (1 = A, 28 = AAAA); 0 = existe, sem registro. */
  async function server(rcode: (type: number) => number): Promise<string> {
    const s = createSocket('udp4')
    close = () => s.close()
    s.on('message', (q, from) => {
      let i = 12
      while (q[i] !== 0) i += q[i] + 1
      const out = Buffer.from(q.subarray(0, i + 5))
      out.writeUInt16BE(0x8180 | rcode(q.readUInt16BE(i + 1)), 2)
      out.writeUInt32BE(0, 6)
      out.writeUInt16BE(0, 10)
      s.send(out, from.port, from.address)
    })
    await new Promise<void>((r) => s.bind(0, '127.0.0.1', r))
    return `127.0.0.1:${s.address().port}`
  }
  const via = async (rcode: (type: number) => number) => code(createNetworkResolver({ servers: [await server(rcode)] }).bind(null, 'alvo.test'))

  it('SERVFAIL é indisponibilidade; NXDOMAIN e "sem registro" não', async () => {
    expect(await via(() => 2)).toBe('dns_unavailable')
    close()
    expect(await via(() => 3)).toBeUndefined()
    close()
    expect(await via(() => 0)).toBeUndefined()
  })
  it('sem A e com AAAA em falha: não dá para dizer que não existe', async () => {
    expect(await via((type) => (type === 1 ? 0 : 2))).toBe('dns_unavailable')
  })
})
