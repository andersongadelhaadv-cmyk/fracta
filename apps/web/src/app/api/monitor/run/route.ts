import type { NextRequest } from 'next/server'
import { runMonitor, formatAlertEmail, PassiveScanner, type ScanDiff } from '@fracta/web-scan'
import { getStore } from '@/lib/scan-store'
import { emailEnabled, sendEmail } from '@/lib/mailer'
import { SITE_URL } from '@/lib/config'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/**
 * POST /api/monitor/run — o job de monitoramento (disparado pelo cron do GitHub Actions).
 * Re-escaneia cada assinatura ativa, compara com o último scan e ALERTA por e-mail só em
 * regressão real. PRIVADO: `Authorization: Bearer <MONITOR_TOKEN>` (404 se o token faltar).
 *
 * Dry-run por PADRÃO: sem `MONITOR_DRY_RUN=0` + `RESEND_API_KEY` + `MONITOR_FROM`, só conta.
 */
function tokenOk(req: NextRequest): boolean {
  const expected = process.env.MONITOR_TOKEN
  if (!expected) return false
  const auth = req.headers.get('authorization') ?? ''
  const got = auth.startsWith('Bearer ') ? auth.slice(7) : ''
  if (got.length !== expected.length) return false
  let diff = 0
  for (let i = 0; i < expected.length; i++) diff |= got.charCodeAt(i) ^ expected.charCodeAt(i)
  return diff === 0
}

export async function POST(req: NextRequest) {
  if (!tokenOk(req)) return Response.json({ error: 'Not found' }, { status: 404 })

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

  const subs = store.listActiveSubscriptions()
  const scanner = new PassiveScanner()
  const dryRun = !emailEnabled()
  let sent = 0
  // Só o id da assinatura: esta resposta é impressa no log PÚBLICO do GitHub Actions.
  const failed: number[] = []

  const alerts = await runMonitor({
    listActive: () => subs,
    getLastScan: (_url, sub) => store.getReference(sub),
    scan: (url) => scanner.scan(url),
    saveScan: (r) => store.save(r),
    markNotified: (id, sid) => store.markNotified(id, sid),
    notify: async (a) => {
      store.bump('monitor_alert')
      if (dryRun) return false // não entregue: a regressão continua valendo na próxima rodada
      const unsubUrl = `${SITE_URL}/api/unsubscribe?token=${encodeURIComponent(a.subscription.unsubToken)}`
      try {
        await sendEmail(a.subscription.email, formatAlertEmail(a.diff, { reportUrl: `${SITE_URL}/r/${a.shareId}`, unsubUrl }), { unsubUrl })
        sent++
        return true
      } catch (e) {
        console.warn(`[monitor] alerta da assinatura ${a.subscription.id} não enviado:`, (e as Error).message)
        failed.push(a.subscription.id)
        return false
      }
    },
  })

  return Response.json(
    { ok: failed.length === 0, dryRun, checked: subs.length, regressed: alerts.length, sent, failed },
    { status: failed.length === 0 ? 200 : 502 }, // o workflow fica vermelho quando um alerta não sai
  )
}
