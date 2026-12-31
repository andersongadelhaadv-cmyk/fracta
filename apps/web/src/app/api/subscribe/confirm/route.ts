import type { NextRequest } from 'next/server'
import { formatWelcomeEmail } from '@fracta/web-scan'
import { getStore, whenFree } from '@/lib/scan-store'
import { sendEmail } from '@/lib/mailer'
import { actionPage } from '@/lib/action-page'
import { SITE_URL } from '@/lib/config'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

export function GET() {
  return actionPage({
    title: 'Confirmar monitoramento',
    message: 'Vamos re-escanear o site toda semana e avisar por e-mail só se a segurança piorar. Dá para cancelar quando quiser.',
    button: 'Confirmar',
  })
}

export async function POST(req: NextRequest) {
  const store = getStore()
  const unavailable = () => actionPage({ title: 'Indisponível', message: 'Não foi possível confirmar agora. Tente de novo em alguns minutos.', status: 503 })
  if (!store) return unavailable()

  const token = new URL(req.url).searchParams.get('token') ?? ''
  let sub: ReturnType<typeof store.confirmSubscription>
  try {
    sub = await whenFree(() => store.confirmSubscription(token))
  } catch (e) {
    console.error('[fracta-web] confirmação não gravada:', (e as Error).message)
    return unavailable()
  }
  if (!sub) {
    return actionPage({ title: 'Link inválido', message: 'Este link já foi usado ou venceu (ele vale 48 horas). Se precisar, peça o monitoramento de novo no relatório.', status: 404 })
  }
  store.bump('monitor_subscribe')

  const unsubUrl = `${SITE_URL}/api/unsubscribe?token=${encodeURIComponent(sub.unsubToken)}`
  const welcome = formatWelcomeEmail({ url: sub.url, unsubUrl, headerSrc: `${SITE_URL}/email/monitor-welcome.png` })
  try {
    await sendEmail(sub.email, welcome, { unsubUrl })
  } catch (e) {
    console.warn('[fracta-web] boas-vindas não enviada:', (e as Error).message) // a assinatura já vale
  }
  return actionPage({ title: 'Monitoramento confirmado', message: 'Pronto. Avisaremos por e-mail se a segurança do site piorar.' })
}
