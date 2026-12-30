import { NextResponse, type NextRequest } from 'next/server'
import { validateScanUrl, withoutSecrets, SsrfError, formatConfirmEmail } from '@fracta/web-scan'
import { getStore } from '@/lib/scan-store'
import { emailEnabled, sendEmail } from '@/lib/mailer'
import { SITE_URL } from '@/lib/config'
import { confirmLimiter, rateLimiter, subscribeLimiter } from '@/lib/rate-limit'
import { resolveHost } from '@/lib/resolver'
import { getClientIp, rateKey } from '@/lib/client-ip'
import { readJsonObject } from '@/lib/read-json'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

// Sem `<>,;:"()`: `x<vitima@site.com>` passaria como caixa nova e furaria o limite por destinatário.
const EMAIL_RE = /^[^@\s<>,;:"()[\]\\]+@[^@\s<>,;:"()[\]\\]+\.[^@\s<>,;:"()[\]\\]+$/
/** Versão do texto de consentimento do `MonitorOptIn`. Mudou o texto, muda a versão. */
const CONSENT_VERSION = 'monitor-2026-12'

/**
 * POST /api/subscribe — PEDE o monitoramento de uma URL. Só vira assinatura quando o dono
 * do e-mail confirma pelo link (double opt-in): sem isso, qualquer um inscreveria terceiros
 * e o consentimento não seria comprovável (LGPD art. 8º, §2º). A resposta é a mesma para
 * e-mail novo, já inscrito ou no limite, para não revelar quem assina.
 */
export async function POST(req: NextRequest) {
  const client = rateKey(getClientIp(req))
  if (!rateLimiter.check(`subscribe:${client}`).allowed) {
    return NextResponse.json({ error: 'Muitos envios. Tente novamente em instantes.' }, { status: 429 })
  }

  const body = await readJsonObject(req)
  if (!body) return NextResponse.json({ error: 'Corpo inválido.' }, { status: 400 })
  const email = typeof body.email === 'string' ? body.email.trim().toLowerCase() : ''
  const rawUrl = typeof body.url === 'string' ? body.url.trim() : ''
  if (!EMAIL_RE.test(email) || email.length > 254) {
    return NextResponse.json({ error: 'E-mail inválido.' }, { status: 400 })
  }
  if (body.consent !== true) {
    return NextResponse.json({ error: 'É preciso consentir com o monitoramento para assinar.' }, { status: 400 })
  }

  let url: string
  try {
    url = withoutSecrets(await validateScanUrl(rawUrl, { resolve: resolveHost }))
  } catch (e) {
    return NextResponse.json(
      { error: e instanceof SsrfError ? `Recusado: ${e.message}.` : 'URL inválida.' },
      { status: 400 },
    )
  }

  const store = getStore()
  if (!store || !emailEnabled()) {
    return NextResponse.json({ error: 'O monitoramento está indisponível no momento. Tente mais tarde.' }, { status: 503 })
  }
  if (!subscribeLimiter.check(client).allowed) {
    return NextResponse.json({ error: 'Muitos pedidos de monitoramento. Tente novamente em uma hora.' }, { status: 429 })
  }
  try {
    const token = store.requestSubscription(email, url, CONSENT_VERSION)
    if (token) {
      // Só envio de verdade gasta o teto; o pedido não confirmado é apagado em 48 h.
      if (!confirmLimiter.check('all').allowed) {
        return NextResponse.json({ error: 'Muitos pedidos de monitoramento agora. Tente mais tarde.' }, { status: 503 })
      }
      const confirmUrl = `${SITE_URL}/api/subscribe/confirm?token=${encodeURIComponent(token)}`
      await sendEmail(email, formatConfirmEmail({ url, confirmUrl }))
    }
  } catch (e) {
    console.warn('[fracta-web] pedido de monitoramento falhou:', (e as Error).message)
    return NextResponse.json({ error: 'Não foi possível enviar a confirmação. Tente novamente.' }, { status: 502 })
  }
  return NextResponse.json({ ok: true }, { status: 200 })
}
