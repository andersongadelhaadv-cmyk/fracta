import type { NextRequest } from 'next/server'
import { getStore } from '@/lib/scan-store'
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
export function POST(req: NextRequest) {
  const store = getStore()
  if (!store) return actionPage({ title: 'Indisponível', message: 'Não foi possível cancelar agora. Tente de novo em alguns minutos.', status: 503 })

  if (!store.unsubscribe(new URL(req.url).searchParams.get('token') ?? '')) {
    return actionPage({ title: 'Nada a cancelar', message: 'Esta assinatura não existe mais: o link já foi usado.', status: 404 })
  }
  store.bump('monitor_unsubscribe')
  return actionPage({ title: 'Cancelado', message: 'Você não vai mais receber alertas deste site, e seu e-mail foi apagado desta assinatura.' })
}
