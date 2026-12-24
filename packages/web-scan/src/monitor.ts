import type { PassiveScanResult } from './types.js'
import { coversChecks, diffScans, type ScanDiff } from './diff.js'

/**
 * Motor de monitoramento contínuo (#4): re-escaneia cada URL assinada, compara com a
 * REFERÊNCIA de cada assinatura e alerta SÓ quando há regressão real. Puro/injetável.
 * Invariantes: baseline (1º scan) não alerta; scan inconclusivo não alerta nem vira
 * referência; "ainda ruim" não re-notifica; a referência só avança depois do aviso
 * entregue, então falha de envio é tentada de novo na próxima rodada.
 */
export interface MonitorSubscription {
  id: number
  email: string
  url: string
  unsubToken: string
  lastNotifiedScanId: string | null
}

export interface MonitorDeps {
  listActive(): MonitorSubscription[]
  /** Referência da assinatura (último estado que ela conhece), ou null se não há. */
  getLastScan(url: string, sub: MonitorSubscription): { shareId: string; result: PassiveScanResult } | null
  /** Re-escaneia o alvo agora. Pode lançar (alvo fora do ar) → pulamos. */
  scan(url: string): Promise<PassiveScanResult>
  /** Persiste o scan novo; devolve o shareId (link do relatório). */
  saveScan(result: PassiveScanResult): string
  /** Avança a referência da assinatura para este scan. */
  markNotified(id: number, shareId: string): void
  /** Entrega o alerta. `false` ou erro = não entregue: a referência não avança. */
  notify?(alert: Alert): Promise<boolean>
}

export interface Alert {
  subscription: Pick<MonitorSubscription, 'id' | 'email' | 'url' | 'unsubToken'>
  diff: ScanDiff
  /** shareId do scan NOVO (link `/r/<shareId>` no e-mail). */
  shareId: string
}

/** Scans simultâneos: o job inteiro precisa caber no timeout do proxy. */
const CONCURRENCY = 5

export async function runMonitor(deps: MonitorDeps): Promise<Alert[]> {
  const byUrl = new Map<string, MonitorSubscription[]>()
  for (const sub of deps.listActive()) byUrl.set(sub.url, [...(byUrl.get(sub.url) ?? []), sub])

  const alerts: Alert[] = []
  const queue = [...byUrl]
  await Promise.all(Array.from({ length: CONCURRENCY }, async () => {
    for (let next = queue.shift(); next; next = queue.shift()) alerts.push(...(await checkUrl(deps, ...next)))
  }))
  return alerts
}

async function checkUrl(deps: MonitorDeps, url: string, subs: MonitorSubscription[]): Promise<Alert[]> {
  const references = subs.map((sub) => deps.getLastScan(url, sub)) // ANTES de salvar o novo

  let current: PassiveScanResult
  try {
    current = await deps.scan(url)
  } catch {
    return [] // alvo inacessível — pula honesto (ausência ≠ regressão)
  }
  const shareId = deps.saveScan(current)
  if (current.grade === null) return [] // inconclusivo: não alerta nem vira referência

  const alerts: Alert[] = []
  for (const [i, sub] of subs.entries()) {
    const reference = references[i]
    const diff = reference && diffScans(reference.result, current)
    if (diff?.regressed) {
      const alert: Alert = { subscription: { id: sub.id, email: sub.email, url, unsubToken: sub.unsubToken }, diff, shareId }
      alerts.push(alert)
      const delivered = deps.notify ? await deps.notify(alert).catch(() => false) : true
      if (!delivered) {
        // Fixa a referência antiga: assinatura nova ainda não tem uma, e o fallback
        // ("último scan da URL") passaria a ser o scan já piorado.
        deps.markNotified(sub.id, reference!.shareId)
        continue
      }
    } else if (reference && reference.result.engine === current.engine && !coversChecks(current, reference.result)) {
      // Scan parcial (ex.: DNS fora do ar) não vira referência: na volta do check, o que ele
      // sempre achou pareceria piora.
      deps.markNotified(sub.id, reference.shareId)
      continue
    }
    deps.markNotified(sub.id, shareId)
  }
  return alerts
}
