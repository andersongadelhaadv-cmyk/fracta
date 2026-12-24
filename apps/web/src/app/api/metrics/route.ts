import type { NextRequest } from 'next/server'
import { hasBearer } from '@/lib/bearer'
import { getStore } from '@/lib/scan-store'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

/**
 * Funil first-party AGREGADO (scans, notas, views de relatório, badges, e-mails).
 * Só números — zero PII, IP, cookie ou fingerprint (coerente com a /privacidade).
 *
 * PRIVADO: exige `Authorization: Bearer <FRACTA_METRICS_TOKEN>`. Se o token não
 * estiver configurado no ambiente, o endpoint responde 404 (não revela existência
 * nem expõe o funil publicamente).
 */
export function GET(req: NextRequest) {
  if (!hasBearer(req, process.env.FRACTA_METRICS_TOKEN)) {
    // 404 (não 401): não revela que o endpoint existe quando o token falta/erra.
    return Response.json({ error: 'Not found' }, { status: 404 })
  }
  const store = getStore()
  if (!store) return Response.json({ ok: false, store: 'down' }, { status: 503 })
  return Response.json({ ok: true, ...store.metricsSummary() }, { status: 200 })
}
