import type { NextRequest } from 'next/server'
import { API_HEADERS, methodNotAllowed, preflight, quotaHeaders, toApiReport } from '@/lib/api-v1'
import { runScan } from '@/lib/run-scan'
import { getStore } from '@/lib/scan-store'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const OPTIONS = () => preflight('POST')
const refuse = methodNotAllowed('POST')
export { refuse as GET, refuse as PUT, refuse as PATCH, refuse as DELETE }

/** POST /api/v1/scan — API pública, sem chave. Contrato em `lib/openapi.ts` e na página /docs/api. */
export async function POST(req: NextRequest) {
  const out = await runScan(req)
  const headers = { ...API_HEADERS, ...quotaHeaders(out.quota) }
  if (!out.ok) {
    return Response.json(
      { error: { code: out.code, message: out.message } },
      { status: out.status, headers: { ...headers, ...(out.retryAfterS ? { 'Retry-After': String(out.retryAfterS) } : {}) } },
    )
  }
  getStore()?.bump('api_scan')
  return Response.json({ ...toApiReport(out.result, out.shareId), cached: out.cached }, { headers })
}
