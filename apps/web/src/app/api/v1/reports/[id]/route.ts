import { API_HEADERS, methodNotAllowed, preflight, toApiReport } from '@/lib/api-v1'
import { getStore } from '@/lib/scan-store'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export const OPTIONS = () => preflight('GET')
const refuse = methodNotAllowed('GET, HEAD')
export { refuse as POST, refuse as PUT, refuse as PATCH, refuse as DELETE }

/** GET /api/v1/reports/{id} — o mesmo relatório de /r/{id}, em JSON. Não gasta análise. */
export async function GET(_req: Request, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  // Quem tem o link lê; buscador não lista falhas de site de terceiro.
  const headers = { ...API_HEADERS, 'X-Robots-Tag': 'noindex' }
  let result
  try {
    result = getStore()?.getByShareId(id)
  } catch (e) {
    console.error('[fracta-web] relatório não lido:', (e as Error).message)
    return Response.json({ error: { code: 'internal_error', message: 'Erro interno. Tente novamente.' } }, { status: 500, headers })
  }
  if (!result) {
    return Response.json({ error: { code: 'not_found', message: 'Relatório não encontrado ou expirado.' } }, { status: 404, headers })
  }
  return Response.json(toApiReport(result, id), { headers })
}
