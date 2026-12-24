import { describe, it, expect, afterAll } from 'vitest'
import http from 'node:http'
import { gzipSync } from 'node:zlib'
import type { AddressInfo } from 'node:net'
import { createSafeClient, MAX_BODY_BYTES } from '../safe-fetch.js'
import { checkLgpdLite, findPrivacyHref } from '../lgpd-lite.js'
import { stripHtml } from '../html-text.js'

/** O alvo do scan é hostil por hipótese: não pode levar o scanner à rede interna nem travá-lo. */
const servers: http.Server[] = []
async function serve(handler: http.RequestListener): Promise<number> {
  const s = http.createServer(handler)
  servers.push(s)
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  return (s.address() as AddressInfo).port
}
afterAll(() => servers.forEach((s) => s.close()))

const codeOf = (p: Promise<unknown>) =>
  p.then(() => 'CONECTOU', (e: { cause?: { code?: string } }) => e.cause?.code)

describe('SSRF: IP literal não passa pelo lookup, tem que ser barrado no conector', () => {
  it('recusa IPv4 interno literal, sem o serviço interno receber requisição', async () => {
    let hits = 0
    const port = await serve((_q, r) => { hits++; r.end('segredo') })
    expect(await codeOf(createSafeClient()(`http://127.0.0.1:${port}`).request('/'))).toBe('ESSRFBLOCKED')
    expect(hits).toBe(0)
  })

  it.each(['[::1]', '[::ffff:127.0.0.1]', '10.0.0.1', '172.17.0.1', '169.254.169.254', '2130706433'])(
    'recusa %s', async (host) => {
      expect(await codeOf(createSafeClient()(`http://${host}:8080`).request('/'))).toBe('ESSRFBLOCKED')
    })

  it('recusa porta de serviço interno mesmo em IP público (vale também no redirect)', async () => {
    expect(await codeOf(createSafeClient()('http://93.184.216.34:6379').request('/'))).toBe('ESSRFBLOCKED')
  })
})

describe('corpo do alvo tem teto', () => {
  it('corta gzip-bomba no teto e avisa que truncou', async () => {
    const bomb = gzipSync(Buffer.alloc(50 * 1024 * 1024, 'a'))
    const port = await serve((_q, r) => { r.writeHead(200, { 'content-encoding': 'gzip' }); r.end(bomb) })
    const res = await createSafeClient(true)(`http://127.0.0.1:${port}`).request('/')
    expect(res.raw.length).toBe(MAX_BODY_BYTES)
    expect(res.truncated).toBe(true)
  })

  it('página normal chega inteira, sem marca de truncada', async () => {
    const port = await serve((_q, r) => { r.end('<p>política ção</p>') })
    const res = await createSafeClient(true)(`http://127.0.0.1:${port}`).request('/')
    expect(res.raw).toBe('<p>política ção</p>')
    expect(res.truncated).toBeUndefined()
  })

  it('página truncada não vira "sem política de privacidade"', () => {
    const ids = (truncated: boolean) => checkLgpdLite('<p>oi</p>', [], 'x', 'r', undefined, undefined, truncated).map((f) => f.title)
    expect(ids(false).join()).toMatch(/Sem link visível/)
    expect(ids(true).join()).not.toMatch(/Sem link visível/)
  })
})

describe('HTML malicioso no tamanho do teto não trava o event loop', () => {
  const fill = (s: string) => s.repeat(Math.ceil(MAX_BODY_BYTES / s.length))
  it.each(['<a ', '<a>', '<a href="', '<a href="/x">', '<', '<script>', '<script ', '<style>', 'gtag(', '<a href="/x"><</a>'])(
    'enchente de %s', (s) => {
      const html = fill(s)
      const t = performance.now()
      findPrivacyHref(html)
      stripHtml(html)
      checkLgpdLite(html, [], 'x', 'r', { text: html, url: 'x' })
      expect(performance.now() - t).toBeLessThan(2_000) // antes: minutos
    })
})

describe('a leitura linear preserva o comportamento', () => {
  it('stripHtml tira script, style e tags', () => {
    expect(stripHtml('<STYLE>a{}</STYLE><p>Olá&nbsp;<b>mundo</b></p><script>x<y</script> 1 < 2')).toBe('Olá mundo 1 < 2')
  })
  it('âncora sem href e não fechada não engole o link seguinte', () => {
    expect(findPrivacyHref('<a name="topo"><p>oi</p><a href="/privacidade">Privacidade</a>')).toBe('/privacidade')
  })
  it('ignora href gigante (iria inteiro para o relatório)', () => {
    expect(findPrivacyHref(`<a href="/privacidade${'x'.repeat(5000)}">p</a>`)).toBeNull()
  })
  it('findPrivacyHref ignora data-href e lê texto aninhado', () => {
    expect(findPrivacyHref('<a href="/b">Blog</a><a data-href="#" class="x" href="/legal"><b>Política de Privacidade</b></a>')).toBe('/legal')
  })
})
