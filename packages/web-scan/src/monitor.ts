import type { PassiveScanResult } from './types.js'
import { coversChecks, diffScans, type ScanDiff } from './diff.js'
import { isHttpsProblem } from './https-check.js'

/**
 * Motor de monitoramento contínuo (#4): re-escaneia cada URL assinada, compara com a
 * REFERÊNCIA de cada assinatura e alerta SÓ quando há regressão real. Puro/injetável.
 * Invariantes: baseline (1º scan) não alerta; scan inconclusivo não alerta nem vira
 * referência, exceto por certificado inválido, avisado uma vez; "ainda ruim" não re-notifica;
 * a referência só avança depois do aviso entregue, então falha de envio é tentada de novo na
 * próxima rodada.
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
  saveScan(result: PassiveScanResult): string | Promise<string>
  /** Avança a referência da assinatura para este scan. */
  markNotified(id: number, shareId: string): void | Promise<void>
  /** Entrega o alerta. `false` ou erro = não entregue: a referência não avança. */
  notify?(alert: Alert): Promise<boolean>
  /** Uma URL terminou: progresso de quem acompanha a rodada. */
  onChecked?(subscriptions: number, regressed: number): void
}

export interface Alert {
  subscription: Pick<MonitorSubscription, 'id' | 'email' | 'url' | 'unsubToken'>
  diff: ScanDiff
  /** shareId do scan NOVO (link `/r/<shareId>` no e-mail). */
  shareId: string
}

/** Scans simultâneos. */
const CONCURRENCY = 5

export async function runMonitor(deps: MonitorDeps): Promise<Alert[]> {
  const byUrl = new Map<string, MonitorSubscription[]>()
  for (const sub of deps.listActive()) byUrl.set(sub.url, [...(byUrl.get(sub.url) ?? []), sub])

  const alerts: Alert[] = []
  const errors: unknown[] = []
  const queue = [...byUrl]
  await Promise.all(Array.from({ length: CONCURRENCY }, async () => {
    for (let next = queue.shift(); next; next = queue.shift()) {
      try {
        const found = await checkUrl(deps, ...next)
        alerts.push(...found)
        deps.onChecked?.(next[1].length, found.length)
      } catch (e) {
        errors.push(e)
      }
    }
  }))
  // Só depois de TODAS as URLs: rejeitar antes deixaria envios correndo com a rodada dada por encerrada.
  if (errors.length > 0) throw errors[0]
  return alerts
}

async function checkUrl(deps: MonitorDeps, url: string, subs: MonitorSubscription[]): Promise<Alert[]> {
  // ANTES de salvar o novo.
  const references = subs.map((sub) => {
    const last = deps.getLastScan(url, sub)
    // Depois de um aviso de certificado, o estado bom conhecido é o scan com nota anterior a ele.
    const graded = last?.result.grade === null
      ? deps.getLastScan(url, { ...sub, lastNotifiedScanId: last.result.previousScanId ?? null })
      : last
    return { last, graded }
  })

  // Fixa a referência antes de salvar: se o processo morrer entre salvar e avisar, o fallback
  // ("último scan da URL") seria o scan já piorado e o alerta se perderia.
  for (const [i, sub] of subs.entries()) {
    const { last } = references[i]
    if (last && last.shareId !== sub.lastNotifiedScanId) await deps.markNotified(sub.id, last.shareId)
  }

  let current: PassiveScanResult
  try {
    current = await deps.scan(url)
  } catch {
    return [] // alvo inacessível — pula honesto (ausência ≠ regressão)
  }
  const shareId = await deps.saveScan(current)
  // Inconclusivo não alerta nem vira referência, salvo se a causa é o certificado.
  if (current.grade === null && !current.findings.some((f) => isHttpsProblem(f, 'bad-certificate'))) return []

  const alerts: Alert[] = []
  for (const [i, sub] of subs.entries()) {
    if (current.grade === null) {
      const { last } = references[i]
      const diff = last && diffScans(last.result, current)
      if (!last || !diff?.regressed) continue // já avisado, ou assinatura sem referência
      // Cópia ligada ao último scan com nota: é com ele que se compara quando o certificado voltar.
      const alertId = await deps.saveScan({ ...current, previousScanId: last.shareId })
      alerts.push(await deliver(deps, sub, diff, alertId, last.shareId))
      continue
    }
    const reference = references[i].graded
    const diff = reference && diffScans(reference.result, current)
    if (diff?.regressed) {
      alerts.push(await deliver(deps, sub, diff, shareId, reference!.shareId))
      continue
    }
    if (reference && reference.result.engine === current.engine && !coversChecks(current, reference.result)) {
      // Scan parcial (ex.: DNS fora do ar) não vira referência: na volta do check, o que ele
      // sempre achou pareceria piora.
      await deps.markNotified(sub.id, reference.shareId)
      continue
    }
    await deps.markNotified(sub.id, shareId)
  }
  return alerts
}

/** Envia o alerta e avança a referência só se ele foi entregue. */
async function deliver(deps: MonitorDeps, sub: MonitorSubscription, diff: ScanDiff, shareId: string, referenceId: string): Promise<Alert> {
  const alert: Alert = { subscription: { id: sub.id, email: sub.email, url: sub.url, unsubToken: sub.unsubToken }, diff, shareId }
  const delivered = deps.notify ? await deps.notify(alert).catch(() => false) : true
  // Não entregue: fixa a referência antiga. Assinatura nova ainda não tem uma, e o fallback
  // ("último scan da URL") passaria a ser o scan já piorado.
  await deps.markNotified(sub.id, delivered ? shareId : referenceId)
  return alert
}
