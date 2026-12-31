import type { NextRequest } from 'next/server'
import { runMonitor, formatAlertEmail, PassiveScanner, type ScanDiff } from '@fracta/web-scan'
import { hasBearer } from '@/lib/bearer'
import { resolveHost } from '@/lib/resolver'
import { getStore, whenFree } from '@/lib/scan-store'
import { emailEnabled, sendEmail } from '@/lib/mailer'
import { SITE_URL } from '@/lib/config'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/** Espera pela rodada antes de responder: abaixo dos 30 s em que o nginx desiste. */
const WAIT_MS = 20_000
/** Escrita do monitor: roda em segundo plano, então pode esperar bastante o banco destravar. */
const WRITE_WAIT_MS = 60_000

type Store = NonNullable<ReturnType<typeof getStore>>
interface Run {
  dryRun: boolean
  checked: number
  regressed: number
  sent: number
  /** Só o id da assinatura: a resposta pode ir para o log PÚBLICO do GitHub Actions. */
  failed: number[]
  /** Alguma URL não pôde ser processada (ex.: banco travado). */
  broken: boolean
  done: Promise<void>
}

// Trava de execução única: enquanto houver rodada, um novo disparo só acompanha a que já corre.
const g = globalThis as unknown as { __fractaMonitorRun?: Run }

/**
 * POST /api/monitor/run — o job de monitoramento (disparado pelo cron do GitHub Actions).
 * Re-escaneia cada assinatura ativa, compara com o último scan e ALERTA por e-mail só em
 * regressão real. A rodada segue em segundo plano; se passar de 20 s, a resposta é 200 com
 * `running: true` e os contadores até ali. PRIVADO: `Authorization: Bearer <MONITOR_TOKEN>` (404 se o token faltar).
 *
 * Dry-run por PADRÃO: sem `MONITOR_DRY_RUN=0` + `RESEND_API_KEY` + `MONITOR_FROM`, só conta.
 */
export async function POST(req: NextRequest) {
  if (!hasBearer(req, process.env.MONITOR_TOKEN)) return Response.json({ error: 'Not found' }, { status: 404 })

  // Test-send (token-gated): prova o pipe REAL (formatAlertEmail + Resend) sem depender de
  // uma regressão espontânea. `{ "test": "voce@dominio" }` → manda 1 alerta de amostra.
  let body: { test?: unknown } = {}
  try { body = await req.json() } catch { /* cron manda sem corpo */ }
  const testTo = typeof body.test === 'string' ? body.test.trim() : ''
  if (testTo) {
    const sampleDiff: ScanDiff = {
      url: 'https://exemplo.com.br/', previousGrade: 'A', currentGrade: 'D', gradeDelta: 'worsened',
      newFindings: [{ id: 'hsts', severity: 'high', title: 'HSTS ausente' } as unknown as ScanDiff['newFindings'][number]],
      resolvedFindings: [], changed: true, regressed: true,
    }
    const email = formatAlertEmail(sampleDiff, {
      reportUrl: `${SITE_URL}/r/exemplo`,
      unsubUrl: `${SITE_URL}/api/unsubscribe?token=amostra`,
    })
    try {
      await sendEmail(testTo, { ...email, subject: `[TESTE] ${email.subject}` })
      return Response.json({ ok: true, testSent: true }, { status: 200 })
    } catch (e) {
      return Response.json({ ok: false, testSent: false, error: (e as Error).message }, { status: 502 })
    }
  }

  const store = getStore()
  if (!store) return Response.json({ ok: false, store: 'down' }, { status: 503 })

  const run = (g.__fractaMonitorRun ??= start(store))
  let timer: NodeJS.Timeout | undefined
  const running = await Promise.race([
    run.done.then(() => false),
    new Promise<true>((r) => { timer = setTimeout(() => r(true), WAIT_MS) }),
  ])
  clearTimeout(timer)

  const { dryRun, checked, regressed, sent, failed, broken } = run
  const ok = failed.length === 0 && !broken
  return Response.json(
    { ok, ...(running ? { running } : {}), dryRun, checked, regressed, sent, failed },
    { status: ok || running ? 200 : 502 }, // o workflow fica vermelho quando um alerta não sai
  )
}

function start(store: Store): Run {
  const run: Run = { dryRun: !emailEnabled(), checked: 0, regressed: 0, sent: 0, failed: [], broken: false, done: Promise.resolve() }
  run.done = execute(store, run)
    .catch((e) => {
      run.broken = true
      console.error('[monitor] rodada incompleta:', (e as Error).message)
    })
    .finally(() => {
      g.__fractaMonitorRun = undefined
      const { dryRun, checked, regressed, sent, failed } = run
      console.log('[monitor] rodada encerrada:', JSON.stringify({ dryRun, checked, regressed, sent, failed: failed.length }))
    })
  return run
}

async function execute(store: Store, run: Run): Promise<void> {
  const scanner = new PassiveScanner({ resolve: resolveHost })
  await runMonitor({
    listActive: () => store.listActiveSubscriptions(),
    getLastScan: (_url, sub) => store.getReference(sub),
    scan: (url) => scanner.scan(url),
    saveScan: (r) => whenFree(() => store.save(r), WRITE_WAIT_MS),
    markNotified: (id, sid) => whenFree(() => store.markNotified(id, sid), WRITE_WAIT_MS),
    onChecked: (subscriptions, regressed) => { run.checked += subscriptions; run.regressed += regressed },
    notify: async ({ subscription: sub, diff, shareId }) => {
      // A rodada pode durar minutos: quem cancelou nesse meio-tempo não recebe mais nada.
      if (!store.listActiveSubscriptions().some((s) => s.id === sub.id)) return false
      store.bump('monitor_alert')
      if (run.dryRun) return false // não entregue: a regressão continua valendo na próxima rodada
      const unsubUrl = `${SITE_URL}/api/unsubscribe?token=${encodeURIComponent(sub.unsubToken)}`
      try {
        await sendEmail(sub.email, formatAlertEmail(diff, { reportUrl: `${SITE_URL}/r/${shareId}`, unsubUrl }), { unsubUrl })
        run.sent++
        return true
      } catch (e) {
        console.warn(`[monitor] alerta da assinatura ${sub.id} não enviado:`, (e as Error).message)
        run.failed.push(sub.id)
        return false
      }
    },
  })
}
