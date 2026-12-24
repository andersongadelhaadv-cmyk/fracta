import { afterEach, beforeEach, describe, expect, it } from 'vitest'
import { mkdtemp, rm, stat } from 'node:fs/promises'
import { createRequire } from 'node:module'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { SqliteFindingStore } from '../index.js'
import type { Finding } from '@fracta/core'

const { DatabaseSync } = createRequire(import.meta.url)('node:sqlite') as typeof import('node:sqlite')

const f = (id: string, agent: string): Finding => ({
  id, runId: 'r', agent, category: 'security', severity: 'high', title: id, description: 'd', recommendation: 'r', createdAt: new Date(),
})

let dir: string
beforeEach(async () => { dir = await mkdtemp(join(tmpdir(), 'fracta-store-')) })
afterEach(async () => { await rm(dir, { recursive: true, force: true }) })

describe('scan parcial não gera regressão falsa', () => {
  it('achado de agente que não rodou continua aberto', () => {
    const store = new SqliteFindingStore(':memory:')
    store.applyStatus('s', [f('auth', 'AUTH Agent'), f('hdr', 'HEADERS Agent')], [], ['AUTH Agent', 'HEADERS Agent'])
    store.applyStatus('s', [f('hdr', 'HEADERS Agent')], [], ['HEADERS Agent']) // check_headers
    const [auth] = store.applyStatus('s', [f('auth', 'AUTH Agent')], [], ['AUTH Agent'])
    expect(auth.status).toBe('open')
    store.close()
  })

  it('regressão verdadeira segue detectada quando o próprio agente rodou limpo', () => {
    const store = new SqliteFindingStore(':memory:')
    store.applyStatus('s', [f('auth', 'AUTH Agent')], [], ['AUTH Agent'])
    store.applyStatus('s', [], [], ['AUTH Agent'])
    const [auth] = store.applyStatus('s', [f('auth', 'AUTH Agent')], [], ['AUTH Agent'])
    expect(auth.status).toBe('regression')
    store.close()
  })

  it('abre banco antigo, sem a coluna agent, e não resolve às cegas', () => {
    const path = join(dir, 'antigo.db')
    const old = new DatabaseSync(path)
    old.exec(`CREATE TABLE finding_history (id TEXT NOT NULL, saas TEXT NOT NULL, camada TEXT NOT NULL,
      severidade TEXT NOT NULL, first_seen TEXT NOT NULL, last_seen TEXT NOT NULL,
      resolved INTEGER NOT NULL DEFAULT 0, suppressed INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (id, saas));
      INSERT INTO finding_history VALUES ('x','s','security','high','a','a',0,0)`)
    old.close()
    const store = new SqliteFindingStore(path)
    store.applyStatus('s', [], [], ['AUTH Agent'])
    expect(store.applyStatus('s', [f('x', 'AUTH Agent')], [], ['AUTH Agent'])[0].status).toBe('open')
    store.close()
  })
})

it.skipIf(process.platform === 'win32')('banco (guarda evidência) nasce 0600', async () => {
  const path = join(dir, 'estado.db')
  const store = new SqliteFindingStore(path)
  store.applyStatus('s', [f('x', 'A')])
  for (const p of [path, `${path}-wal`]) expect((await stat(p)).mode & 0o777).toBe(0o600)
  store.close()
})
