import { describe, it, expect, afterAll } from 'vitest'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassiveScanner } from '../passive-scanner.js'

const POLICY = `<p>encarregado, base legal, direitos do titular, retenção, transferência internacional ${'texto '.repeat(60)}</p>`
const servers: http.Server[] = []
async function serve(handler: http.RequestListener): Promise<string> {
  const s = http.createServer(handler)
  servers.push(s)
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  return `http://127.0.0.1:${(s.address() as AddressInfo).port}`
}
afterAll(() => servers.forEach((s) => s.close()))
const scan = (url: string) => new PassiveScanner({ allowPrivateForTest: true }).scan(url)

describe('PassiveScanner lê o que o usuário pediu', () => {
  it('erro 5xx é inconclusivo, nunca nota', async () => {
    const r = await scan(await serve((_q, res) => { res.writeHead(500); res.end('erro') }))
    expect(r.grade).toBeNull()
    expect(r.verdict).toBe('inconclusive')
  })

  it('analisa todos os Set-Cookie, não só o último', async () => {
    const r = await scan(await serve((_q, res) => {
      res.setHeader('set-cookie', ['a=1; Path=/', 'b=2; Path=/', 'c=3; Secure; HttpOnly; SameSite=Lax'])
      res.end('oi')
    }))
    const cookies = r.findings.filter((f) => f.agent === 'COOKIE Check').map((f) => f.title).join()
    expect(cookies).toMatch(/: a/)
    expect(cookies).toMatch(/: b/)
  })

  it.each(['/app', '/?utm_source=x', '/app/inicio?a=1'])('URL %s é pedida como está, e a política resolve como link', async (path) => {
    const seen: string[] = []
    const base = await serve((q, res) => {
      seen.push(q.url!)
      res.end(q.url === '/privacidade' ? POLICY : '<a href="/privacidade">Política de Privacidade</a>')
    })
    const r = await scan(base + path)
    expect(new Set(seen)).toEqual(new Set([path, '/privacidade']))
    expect(r.findings.find((f) => /analisada automaticamente/.test(f.title))?.description).toMatch(/todos os itens-chave/)
  })

  it('política que dá 404 não é lida como política', async () => {
    const r = await scan(await serve((q, res) => {
      if (q.url === '/privacidade') { res.writeHead(404); res.end(POLICY) } else res.end('<a href="/privacidade">Privacidade</a>')
    }))
    expect(r.findings.some((f) => /analisada automaticamente/.test(f.title))).toBe(false)
  })
})
