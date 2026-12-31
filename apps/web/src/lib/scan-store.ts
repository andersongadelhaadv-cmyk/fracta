import 'server-only'
import { SqliteScanStore } from '@fracta/web-scan'
import { DB_PATH } from './config'

type Store = SqliteScanStore | null

// Singleton via globalThis p/ sobreviver ao HMR do dev e não reabrir o DB a cada request.
const g = globalThis as unknown as { __fractaStore?: Store }

/**
 * Store com degradação graciosa: se `node:sqlite` faltar (Node < 22.5), o scan
 * ainda roda — só não persiste/compartilha. Falha de persistência nunca derruba
 * a detecção (regra do core).
 */
export function getStore(): Store {
  if (g.__fractaStore !== undefined) return g.__fractaStore
  try {
    g.__fractaStore = new SqliteScanStore(DB_PATH)
  } catch (e) {
    console.warn('[fracta-web] store indisponível, seguindo sem persistência:', (e as Error).message)
    g.__fractaStore = null
  }
  return g.__fractaStore
}

const isLocked = (e: unknown) => (e as { errcode?: number }).errcode === 5 || /database is locked/.test((e as Error).message)
let queue: Promise<unknown> = Promise.resolve()

/**
 * Escrita que não pode se perder: com o banco travado por outro processo, tenta de novo por até
 * `maxMs` sem parar o site. Em fila, porque cada tentativa bloqueia o processo por um instante.
 */
export async function whenFree<T>(write: () => T, maxMs = 5_000): Promise<T> {
  try {
    return write()
  } catch (e) {
    if (!isLocked(e)) throw e
  }
  const until = Date.now() + maxMs
  const turn = queue.then(async () => {
    for (;;) {
      await new Promise((r) => setTimeout(r, 200))
      try {
        return write()
      } catch (e) {
        if (!isLocked(e) || Date.now() >= until) throw e
      }
    }
  })
  queue = turn.catch(() => {})
  return turn
}
