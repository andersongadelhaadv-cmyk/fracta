import type { NextRequest } from 'next/server'
import { getStore, whenFree } from '@/lib/scan-store'
import { actionPage } from '@/lib/action-page'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export function GET() {
  return actionPage({
    title: 'Cancelar monitoramento',
    message: 'Você deixa de receber os alertas deste site e apagamos seu e-mail desta assinatura.',
    button: 'Cancelar monitoramento',
  })
}

/** Botão da página e também o cancelamento em 1 clique do cliente de e-mail (RFC 8058). */
export async function POST(req: NextRequest) {
  const store = getStore()
  const unavailable = () => actionPage({ title: 'Indisponível', message: 'Não foi possível cancelar agora. Tente de novo em alguns minutos.', status: 503 })
  if (!store) return unavailable()

  const token = new URL(req.url).searchParams.get('token') ?? ''
  let removed: boolean
  try {
    removed = await whenFree(() => store.unsubscribe(token))
  } catch (e) {
    console.error('[fracta-web] cancelamento não gravado:', (e as Error).message)
    return unavailable()
  }
  if (!removed) {
    return actionPage({ title: 'Nada a cancelar', message: 'Esta assinatura não existe mais: o link já foi usado.', status: 404 })
  }
  store.bump('monitor_unsubscribe')
  return actionPage({ title: 'Cancelado', message: 'Você não vai mais receber alertas deste site, e seu e-mail foi apagado desta assinatura.' })
}
