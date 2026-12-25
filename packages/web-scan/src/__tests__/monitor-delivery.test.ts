import { describe, it, expect } from 'vitest'
import type { Finding } from '@fracta/core'
import { runMonitor, type MonitorDeps } from '../monitor.js'
import { diffScans } from '../diff.js'
import { SqliteScanStore } from '../scan-store.js'
import type { PassiveScanResult, ScanGrade } from '../types.js'

const URL_ = 'https://x.com/'
const f = (id: string, severity: Finding['severity'] = 'high') => ({ id, severity, title: id }) as unknown as Finding
const res = (grade: ScanGrade | null, findings: Finding[] = [], engine?: string): PassiveScanResult => ({
  url: URL_, findings, grade, score: null, verdict: grade ? 'ok' : 'inconclusive', checks: [], scannedAt: '', engine,
})

/** Rodada do monitor com o store REAL (só a rede e o envio são falsos). */
function harness(emails: string[]) {
  const store = new SqliteScanStore(':memory:')
  let t = Date.now()
  const save = (r: PassiveScanResult) => store.save(r, { now: () => ++t })
  save(res('A'))
  for (const e of emails) store.subscribe(e, URL_)
  const run = async (current: PassiveScanResult, notify: MonitorDeps['notify'] = async () => true) =>
    (await runMonitor({
      listActive: () => store.listActiveSubscriptions(),
      getLastScan: (_url, sub) => store.getReference(sub),
      scan: async () => current,
      saveScan: save,
      markNotified: (id, sid) => store.markNotified(id, sid),
      notify,
    })).map((a) => a.subscription.email).sort()
  return { run, save }
}

describe('monitor: nenhum alerta real se perde', () => {
  it('dois assinantes da mesma URL são avisados', async () => {
    expect(await harness(['a@x.com', 'b@x.com']).run(res('F'))).toEqual(['a@x.com', 'b@x.com'])
  })

  it('scan público feito depois da queda não esconde a regressão', async () => {
    const h = harness(['a@x.com'])
    await h.run(res('A'))
    h.save(res('F'))
    expect(await h.run(res('F'))).toEqual(['a@x.com'])
  })

  it('envio que falha é tentado de novo; entregue, não repete', async () => {
    const h = harness(['a@x.com'])
    await h.run(res('F'), async () => { throw new Error('Resend 500') })
    await h.run(res('F'), async () => false)
    expect(await h.run(res('F'))).toEqual(['a@x.com'])
    expect(await h.run(res('F'))).toEqual([])
  })
})

describe('monitor: nenhum alerta é inventado', () => {
  it('site que cai e volta igual não alerta; se volta pior, alerta', async () => {
    const h = harness(['a@x.com'])
    await h.run(res('C', [f('hsts')]))
    expect(await h.run(res(null))).toEqual([])
    expect(await h.run(res('C', [f('hsts')]))).toEqual([])
    await h.run(res(null))
    expect(await h.run(res('F', [f('hsts')]))).toEqual(['a@x.com'])
  })

  it('check que falha numa semana e volta na outra não alerta', async () => {
    const dns = (status: 'ok' | 'skipped', r: PassiveScanResult) => ({ ...r, checks: [{ name: 'headers', status: 'ok' as const }, { name: 'dns', status }] })
    const h = harness(['a@x.com'])
    await h.run(dns('ok', res('C', [f('spf')])))
    expect(await h.run(dns('skipped', res('B')))).toEqual([])
    expect(await h.run(dns('ok', res('C', [f('spf')])))).toEqual([])
    // piora real no meio da falha é avisada uma vez, e a volta do check não repete
    expect(await h.run(dns('skipped', res('D', [f('hsts')])))).toEqual(['a@x.com'])
    expect(await h.run(dns('ok', res('E', [f('hsts'), f('spf')])))).toEqual([])
  })

  it('achado info novo não é regressão', () => {
    expect(diffScans(res('A'), res('A', [f('x', 'info')])).regressed).toBe(false)
  })

  it('mudança nas regras do Fracta não é regressão do site', () => {
    expect(diffScans(res('A', [], 'v1'), res('C', [f('x')], 'v2')).regressed).toBe(false)
  })
})
