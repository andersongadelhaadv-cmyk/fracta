import { describe, it, expect } from 'vitest'
import type { Finding } from '@fracta/core'
import { runMonitor, type Alert } from '../monitor.js'
import { formatAlertEmail } from '../alert-email.js'
import { httpsFinding } from '../https-check.js'
import { SqliteScanStore } from '../scan-store.js'
import type { PassiveScanResult, ScanGrade } from '../types.js'

const URL_ = 'https://x.com/'
const ALL = ['security-headers', 'https', 'http-redirect', 'cookies+lgpd', 'email-dns']
const f = (id: string, agent: string) => ({ id, agent, severity: 'high', title: id }) as unknown as Finding
const res = (grade: ScanGrade | null, findings: Finding[] = [], skipped: string[] = []): PassiveScanResult => ({
  url: URL_, findings, grade, score: null, verdict: grade ? 'ok' : 'inconclusive', scannedAt: '', engine: 'e',
  checks: ALL.map((name) => ({ name, status: skipped.includes(name) ? 'skipped' : 'ok' })),
})
const HSTS = f('hsts', 'HEADERS Agent')
const SPF = f('spf', 'DNS Agent')
const expired = () => res(null, [httpsFinding({ kind: 'bad-certificate', code: 'CERT_HAS_EXPIRED' }, 'x.com', 'r')], ['security-headers', 'http-redirect', 'cookies+lgpd'])
const down = () => res(null, [], ['security-headers', 'https', 'http-redirect', 'cookies+lgpd'])

function harness(first: PassiveScanResult) {
  const store = new SqliteScanStore(':memory:')
  let t = Date.now()
  const save = (r: PassiveScanResult) => store.save(r, { now: () => ++t })
  const { id } = store.subscribe('a@x.com', URL_)
  store.markNotified(id, save(first))
  return (current: PassiveScanResult, notify: (a: Alert) => Promise<boolean> = async () => true) => runMonitor({
    listActive: () => store.listActiveSubscriptions(), getLastScan: (_u, sub) => store.getReference(sub),
    scan: async () => current, saveScan: save, markNotified: (i, s) => store.markNotified(i, s), notify,
  })
}

describe('certificado inválido', () => {
  it('avisa uma vez, e o e-mail funciona sem nota', async () => {
    const run = harness(res('A'))
    const [alert] = await run(expired())
    const mail = formatAlertEmail(alert.diff, { reportUrl: 'r', unsubUrl: 'u' })
    expect(mail.text).toContain('Certificado TLS inválido')
    expect(mail.text).toContain('não avaliada')
    expect(mail.text + mail.subject).not.toMatch(/null|undefined/)
    expect(await run(expired())).toEqual([])
    expect(await run(down())).toEqual([])
    expect(await run(expired())).toEqual([])
  })
  it('envio que falha é tentado de novo', async () => {
    const run = harness(res('A'))
    await run(expired(), async () => false)
    expect(await run(expired())).toHaveLength(1)
  })
  it('renovado igual não alerta; vencendo de novo, alerta', async () => {
    const run = harness(res('A'))
    await run(expired())
    expect(await run(res('A'))).toEqual([])
    expect(await run(expired())).toHaveLength(1)
  })
  it('renovado, mas com o site pior que antes, alerta', async () => {
    const run = harness(res('A'))
    await run(expired())
    expect((await run(res('B', [HSTS])))[0].diff.previousGrade).toBe('A')
  })
  it('site fora do ar continua sem alerta', async () => {
    expect(await harness(res('A'))(down())).toEqual([])
  })
})

describe('só compara checks que rodaram nos dois lados', () => {
  it('check ausente na referência não esconde a queda nos outros', async () => {
    const [a] = await harness(res('A', [], ['http-redirect']))(res('D', [HSTS]))
    expect(a.diff).toMatchObject({ regressed: true, gradeDelta: 'unknown' })
    expect(a.diff.newFindings.map((x) => x.id)).toEqual(['hsts'])
  })
  it('achado e nota vindos só do check que voltou não são piora', async () => {
    expect(await harness(res('A', [], ['email-dns']))(res('C', [SPF]))).toEqual([])
    const redirect = httpsFinding({ kind: 'no-redirect' }, 'x.com', 'r')
    expect(await harness(res('A', [], ['http-redirect']))(res('B', [redirect]))).toEqual([])
  })
  it('achado de check que agora não rodou não aparece como resolvido', async () => {
    const [a] = await harness(res('B', [SPF]))(res('C', [HSTS], ['email-dns']))
    expect(a.diff.resolvedFindings).toEqual([])
  })
})
