import { describe, it, expect, afterAll } from 'vitest'
import http from 'node:http'
import type { AddressInfo } from 'node:net'
import { PassiveScanner } from '../passive-scanner.js'
import { grade } from '../grader.js'
import { diffScans } from '../diff.js'
import { httpsFinding } from '../https-check.js'
import { detectBotChallenge } from '../bot-challenge.js'
import { DnsAgent } from '@fracta/agent-dns'
import type { PassiveScanResult } from '../types.js'

const OK = {
  'content-type': 'text/html', 'strict-transport-security': 'max-age=31536000', 'x-content-type-options': 'nosniff', 'x-frame-options': 'DENY',
  'referrer-policy': 'no-referrer', 'permissions-policy': 'camera=()',
}
const FULL = "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'none'; form-action 'self'"
const PAGE = `<body><p>${'texto '.repeat(60)}</p><a href="/x">Privacidade</a>`
const servers: http.Server[] = []
afterAll(() => servers.forEach((s) => s.close()))
async function scan(headers: http.OutgoingHttpHeaders, status = 200, body = PAGE) {
  const s = http.createServer((_q, r) => { r.writeHead(status, headers); r.end(body) })
  servers.push(s)
  await new Promise<void>((r) => s.listen(0, '127.0.0.1', r))
  return new PassiveScanner({ allowPrivateForTest: true }).scan(`http://127.0.0.1:${(s.address() as AddressInfo).port}`)
}
const csp = (v: string) => ({ ...OK, 'content-security-policy': v })

describe('CSP na nota', () => {
  it('sem CSP e resto perfeito não é A; com CSP completo é A', async () => {
    expect((await scan(OK)).grade).toBe('B')
    expect(await scan(csp(FULL))).toMatchObject({ grade: 'A', score: 100 })
  })
  it.each([
    'upgrade-insecure-requests', "default-src 'self'", "frame-ancestors *; script-src * 'unsafe-inline' 'unsafe-eval'",
    "default-src * 'unsafe-inline' 'unsafe-eval'; frame-ancestors *; form-action *; base-uri *",
  ])('CSP "%s" nunca custa mais que nenhum', async (v) => {
    const none = await scan(OK)
    const weak = await scan(csp(v))
    expect(weak.score!).toBeGreaterThanOrEqual(none.score!)
    expect(weak.findings.every((f) => !['high', 'critical'].includes(f.severity))).toBe(true)
    // Publicar um CSP incompleto não vira alerta de piora; retirá-lo vira.
    expect(diffScans({ ...none, engine: 'e' }, { ...weak, engine: 'e' }).regressed).toBe(false)
    expect(diffScans(weak, none).regressed).toBe(true)
  })
  it('só Report-Only vale o mesmo que ausente', async () => {
    expect((await scan({ ...OK, 'content-security-policy-report-only': FULL })).score).toBe((await scan(OK)).score)
  })
})

it('sem HTTPS a nota não passa de E', () => {
  expect(grade([httpsFinding({ kind: 'no-https' }, 'x', 'r')])).toEqual({ grade: 'E', score: 39 })
})

describe('status HTTP', () => {
  it.each([401, 403, 429])('%s → inconclusivo, com o motivo', async (status) => {
    const r = await scan(csp(FULL), status, 'negado')
    expect(r).toMatchObject({ grade: null, score: null, verdict: 'inconclusive' })
    expect(r.findings.map((f) => f.title)).toEqual([`O site recusou o acesso (HTTP ${status}) e não foi avaliado`])
  })
  it.each([404, 410])('%s → nota com aviso info', async (status) => {
    const r = await scan(csp(FULL), status)
    expect(r.grade).toBe('A')
    expect(r.findings).toMatchObject([{ severity: 'info', title: `A página analisada é de erro (HTTP ${status})` }])
  })
})

it('IP e plataforma: email-dns é skipped, não ok', async () => {
  expect((await scan(OK)).checks.find((c) => c.name === 'email-dns')?.status).toBe('skipped')
})

describe('challenge-platform em página comum do Cloudflare', () => {
  const jsd = '<script>a.src="/cdn-cgi/challenge-platform/scripts/jsd/main.js"</script>'
  const cf = { server: 'cloudflare' }
  it('200 não é desafio e recebe nota', async () => {
    expect(detectBotChallenge(200, cf, jsd).challenged).toBe(false)
    expect((await scan({ ...csp(FULL), ...cf }, 200, PAGE + jsd)).grade).toBe('A')
  })
  it('com status de bloqueio, cf_chl_opt ou título de desafio, é', () => {
    expect(detectBotChallenge(403, cf, jsd).challenged).toBe(true)
    expect(detectBotChallenge(200, cf, '<script>window._cf_chl_opt={}</script>').challenged).toBe(true)
    expect(detectBotChallenge(200, cf, '<title>Just a moment...</title>').challenged).toBe(true)
  })
})

describe('correção parcial não é piora, e o caminho de volta é', () => {
  const both = (a: PassiveScanResult, b: PassiveScanResult) =>
    [diffScans({ ...a, engine: 'e' }, { ...b, engine: 'e' }).regressed, diffScans({ ...b, engine: 'e' }, { ...a, engine: 'e' }).regressed]
  const { 'strict-transport-security': _h, ...noHsts } = csp(FULL)
  const { 'x-frame-options': _x, ...noXfo } = csp(FULL.replace("frame-ancestors 'none'", 'frame-ancestors *'))

  it('HSTS ausente → curto', async () => {
    expect(both(await scan(noHsts), await scan({ ...noHsts, 'strict-transport-security': 'max-age=300' }))).toEqual([false, true])
  })
  it('X-Frame-Options publicado com frame-ancestors aberto', async () => {
    expect(both(await scan(noXfo), await scan({ ...noXfo, 'x-frame-options': 'DENY' }))).toEqual([false, true])
  })
  it.each([
    ['DMARC p=none', { d: 'v=DMARC1; p=none' }, false], ['SPF ?all', { s: 'v=spf1 a ?all' }, false],
    ['SPF +all, que é pior que nenhum', { s: 'v=spf1 +all' }, true],
  ])('%s', async (_n, rec: { d?: string; s?: string }, worse) => {
    const dns = async (r: { d?: string; s?: string }) => {
      const findings = await new DnsAgent({
        resolveTxt: async (h: string) => { const v = h.startsWith('_dmarc.') ? r.d : h === 'x.com' ? r.s : undefined; return v ? [[v]] : [] },
        resolveMx: async () => [{ exchange: 'mx.x.com', priority: 1 }],
      }).run({ target: { name: 'x', url: 'https://x.com', stack: [] }, depth: 'full', agents: [], runId: 'r', startedAt: new Date() })
      return { url: 'https://x.com/', findings, ...grade(findings), verdict: 'ok', checks: [], scannedAt: '' } as PassiveScanResult
    }
    expect(both(await dns({}), await dns(rec))[0]).toBe(worse)
    if (!worse) expect(both(await dns({}), await dns(rec))[1]).toBe(true)
  })
})
it('título comum com "Um momento" não é desafio', () => {
  const page = (t: string) => detectBotChallenge(200, { server: 'cloudflare' }, `<title>${t}</title>`).challenged
  expect([page('Um momento de paz | Blog'), page('Um momento…'), page('Just a moment...')]).toEqual([false, true, true])
})
