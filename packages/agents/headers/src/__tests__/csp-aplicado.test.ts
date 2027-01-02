import { describe, it, expect, afterEach, vi } from 'vitest'
import { HeadersAgent, isCspFinding } from '../index.js'
import { metaCsp } from '../csp.js'

const CSP = "default-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'"
const BOM: Record<string, string> = {
  'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()',
}
const scan = (headers: Record<string, string>, html = '<html></html>', stack: string[] = []) => {
  vi.stubGlobal('fetch', async () => new Response(html, { headers }))
  return new HeadersAgent().run({
    target: { name: 'd', url: 'https://alvo.com.br', stack }, depth: 'quick', agents: [], runId: 'r', startedAt: new Date(),
  })
}
const semXfo = Object.fromEntries(Object.entries(BOM).filter(([k]) => k !== 'x-frame-options'))
afterEach(() => vi.unstubAllGlobals())

describe('CSP ausente, Report-Only e em <meta>', () => {
  it('ausente e só Report-Only são medium', async () => {
    expect((await scan(BOM)).map(f => f.severity)).toEqual(['medium'])
    expect((await scan({ ...BOM, 'content-security-policy-report-only': CSP })).map(f => f.severity)).toEqual(['medium'])
  })
  it('em <meta> é reconhecida, com aviso, e não é "ausente"', async () => {
    const f = await scan(BOM, `<head><meta content="${CSP.replaceAll("'", '&#x27;')}" http-equiv="Content-Security-Policy"></head>`)
    expect(f.map(x => [x.severity, x.title])).toEqual([['info', 'CSP definida só em <meta> (frame-ancestors e report-uri não valem ali)']])
  })
  it('fraqueza da política em <meta> é apontada, e frame-ancestors ali não protege', async () => {
    const f = await scan(semXfo, `<meta http-equiv="content-security-policy" content="${CSP}; script-src 'unsafe-inline'; frame-ancestors 'none'">`)
    expect(f.map(x => x.title)).toEqual(expect.arrayContaining(['Security header ausente: x-frame-options', "CSP com 'unsafe-inline' em script-src"]))
  })
  it.each([
    ['comentário', `<!-- <meta http-equiv="Content-Security-Policy" content="${CSP}"> -->`],
    ['script', `<script>var a = '<meta http-equiv="Content-Security-Policy" content="x">'</script>`],
    ['corpo', `<body><meta http-equiv="Content-Security-Policy" content="${CSP}">`],
    ['report-only', `<meta http-equiv="Content-Security-Policy-Report-Only" content="${CSP}">`],
    ['só diretiva ignorada', `<meta http-equiv="Content-Security-Policy" content="frame-ancestors 'none'">`],
  ])('%s não conta como CSP', (_n, html) => expect(metaCsp(html)).toBe(''))
  it.each(['<meta ', '<!--', '<script>', '<meta http-equiv="content-security-policy" content="', '<meta>', '<title>'])('enchente de %s não trava', (s) => {
    const html = s.repeat(Math.ceil(2_000_000 / s.length))
    const t = performance.now()
    metaCsp(html)
    expect(performance.now() - t).toBeLessThan(2_000)
  })
  it.each([
    ['uma política', `<meta http-equiv="content-security-policy" content="${','.repeat(2_000_000)}">`],
    ['muitas políticas', `<meta http-equiv="content-security-policy" content="a,b">`.repeat(35_000)],
  ])('CSP gigante em <meta> (%s) tem teto', (_n, html) => expect(metaCsp(html)).toHaveLength(64 * 1024))
})

describe('clickjacking conta uma vez', () => {
  it('sem X-Frame-Options nem frame-ancestors → só o achado de X-Frame-Options', async () => {
    expect((await scan({ ...semXfo, 'content-security-policy': CSP })).map(f => f.title)).toEqual(['Security header ausente: x-frame-options'])
  })
  it('X-Frame-Options válido protege: falta de frame-ancestors é informativa', async () => {
    expect((await scan({ ...BOM, 'content-security-policy': CSP })).map(f => f.severity)).toEqual(['info'])
  })
  it('frame-ancestors aberto anula o X-Frame-Options → low', async () => {
    const f = await scan({ ...BOM, 'content-security-policy': `${CSP}; frame-ancestors *` })
    expect(f.map(x => [x.severity, isCspFinding(x)])).toEqual([['low', true]])
  })
})

it.each([[[]], [['nextjs']], [['nestjs']]])('recomendação traz o header pronto (stack %j)', async (stack) => {
  const recs = (await scan({}, undefined, stack)).map(f => f.recommendation).join('\n')
  for (const ready of [
    'Strict-Transport-Security: max-age=31536000', 'X-Content-Type-Options: nosniff', 'X-Frame-Options: SAMEORIGIN',
    'Referrer-Policy: strict-origin-when-cross-origin', 'Permissions-Policy: camera=(), microphone=(), geolocation=()',
    "Content-Security-Policy-Report-Only: default-src 'self'",
  ]) expect(recs).toContain(ready)
  expect(recs).not.toMatch(/valor recomendado/)
})
