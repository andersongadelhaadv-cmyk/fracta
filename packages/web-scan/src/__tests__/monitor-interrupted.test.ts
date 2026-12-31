import { mkdtempSync, rmSync } from 'node:fs'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import type { DatabaseSync } from 'node:sqlite'
import { describe, expect, it, vi } from 'vitest'
import { runMonitor, type MonitorDeps } from '../monitor.js'
import { SqliteScanStore } from '../scan-store.js'
import type { PassiveScanResult, ScanGrade } from '../types.js'

const res = (url: string, grade: ScanGrade): PassiveScanResult => ({
  url, findings: [], grade, score: null, verdict: 'ok', checks: [], scannedAt: '',
})
let t = Date.now()
const deps = (store: SqliteScanStore, over: Partial<MonitorDeps> = {}): MonitorDeps => ({
  listActive: () => store.listActiveSubscriptions(),
  getLastScan: (_url, sub) => store.getReference(sub),
  scan: async (url) => res(url, 'F'),
  saveScan: (r) => store.save(r, { now: () => ++t }),
  markNotified: (id, sid) => store.markNotified(id, sid),
  notify: async () => true,
  ...over,
})

describe('rodada interrompida', () => {
  it('processo morto antes da entrega: a próxima rodada ainda avisa', async () => {
    const store = new SqliteScanStore(':memory:')
    store.subscribe('a@x.com', 'https://x.com/') // sem referência fixada
    store.save(res('https://x.com/', 'A'), { now: () => ++t })
    const notify = vi.fn(() => new Promise<boolean>(() => {})) // nunca volta: SIGTERM no meio do envio
    void runMonitor(deps(store, { notify }))
    await vi.waitFor(() => expect(notify).toHaveBeenCalled())
    expect(await runMonitor(deps(store))).toHaveLength(1)
    expect(await runMonitor(deps(store))).toHaveLength(0)
  })

  it('erro numa URL não abandona as outras, e só aparece no fim', async () => {
    const store = new SqliteScanStore(':memory:')
    const urls = Array.from({ length: 8 }, (_, i) => `https://x${i}.com/`)
    for (const u of urls) { store.save(res(u, 'A')); store.subscribe('a@x.com', u) }
    const notify = vi.fn(async () => true)
    let checked = 0
    await expect(runMonitor(deps(store, {
      saveScan: (r) => { if (r.url === urls[0]) throw new Error('database is locked'); return store.save(r) },
      notify, onChecked: (n) => { checked += n },
    }))).rejects.toThrow('locked')
    expect([notify.mock.calls.length, checked]).toEqual([7, 7])
  })
})

describe('banco travado por outro processo', () => {
  it('abre, lê e falha rápido na escrita, sem deixar nada pela metade', () => {
    const dir = mkdtempSync(join(tmpdir(), 'fracta-'))
    const path = join(dir, 'x.db')
    const { DatabaseSync: Db } = createRequire(import.meta.url)('node:sqlite') as { DatabaseSync: new (p: string) => DatabaseSync }
    const store = new SqliteScanStore(path)
    const token = store.requestSubscription('a@x.com', 'https://x.com/', 'v1')!
    const other = new Db(path)
    other.exec('BEGIN EXCLUSIVE')
    const start = performance.now()
    const late = new SqliteScanStore(path) // subir durante um backup
    for (let i = 0; i < 100; i++) store.bump('scan')
    expect(() => store.confirmSubscription(token)).toThrow(/locked/)
    expect(store.listActiveSubscriptions()).toEqual([])
    expect(performance.now() - start).toBeLessThan(600)
    other.exec('ROLLBACK')
    expect(store.confirmSubscription(token)).not.toBeNull() // o link não foi gasto na tentativa
    for (const c of [store, late, other]) c.close()
    rmSync(dir, { recursive: true })
  })
})

it('cancelRequest devolve a vaga do destinatário, mas não apaga consentimento confirmado', () => {
  const s = new SqliteScanStore(':memory:')
  for (let i = 0; i < 5; i++) s.cancelRequest(s.requestSubscription('a@x.com', 'https://x.com/', 'v1')!)
  const token = s.requestSubscription('a@x.com', 'https://x.com/', 'v1')!
  s.confirmSubscription(token)
  s.cancelRequest(token)
  expect(s.listActiveSubscriptions()).toHaveLength(1)
})
