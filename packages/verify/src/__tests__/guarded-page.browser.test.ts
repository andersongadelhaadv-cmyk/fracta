import { afterAll, beforeAll, describe, expect, it } from 'vitest'
import { createServer, type Server } from 'node:http'
import type { AddressInfo } from 'node:net'
import { RuntimeVerifier } from '../verifier.js'

let hasBrowser = false
try {
  const pw = await import('playwright')
  const b = await pw.chromium.launch({ headless: true })
  await b.close()
  hasBrowser = true
} catch { hasBrowser = false }

const listen = (s: Server): Promise<number> =>
  new Promise(r => s.listen(0, '127.0.0.1', () => r((s.address() as AddressInfo).port)))

// `localhost` faz o papel de host público; qualquer outro nome ou IP é interno.
const resolver = async (host: string): Promise<string[]> => (host === 'localhost' ? ['93.184.216.34'] : [host])

describe.runIf(hasBrowser)('página hostil não alcança host interno por nenhum canal (browser real)', () => {
  let internal: Server, evil: Server
  let pInt = 0, pEvil = 0
  let hits: string[] = []

  beforeAll(async () => {
    internal = createServer((req, res) => { hits.push(`http ${req.url}`); res.end('SEGREDO') })
    internal.on('upgrade', (req, socket) => { hits.push(`ws ${req.url}`); socket.destroy() })
    pInt = await listen(internal)
    evil = createServer((_req, res) => {
      res.setHeader('content-type', 'text/html')
      res.end(`<script>
        new WebSocket('ws://127.0.0.1:${pInt}/websocket');
        window.open('http://127.0.0.1:${pInt}/popup');
        fetch('http://127.0.0.1:${pInt}/fetch', { mode: 'no-cors' });
        fetch('http://[::ffff:7f00:1]:${pInt}/mapeado', { mode: 'no-cors' });
        new Image().src = 'http://2130706433:${pInt}/decimal';
      </script>`)
    })
    pEvil = await listen(evil)
  })
  afterAll(() => { internal.close(); evil.close() })

  it('fetch, IP mapeado, IP decimal, popup e WebSocket são barrados', async () => {
    hits = []
    const r = await new RuntimeVerifier({ resolver }).verifyConsent(`http://localhost:${pEvil}/`, { timeoutMs: 8000 })
    expect(r.verdict).toBe('ok') // a página pública em si carregou
    expect(hits).toEqual([])
  }, 30_000)
})
