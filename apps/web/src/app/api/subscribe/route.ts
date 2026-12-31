import { NextResponse, type NextRequest } from 'next/server'
import { validateScanUrl, withoutSecrets, SsrfError, formatConfirmEmail } from '@fracta/web-scan'
import { getStore, whenFree } from '@/lib/scan-store'
import { emailEnabled, sendEmail } from '@/lib/mailer'
import { SITE_URL } from '@/lib/config'
import { confirmFull, confirmMail, rateLimiter, subscribeLimiter, takeConfirmSlot } from '@/lib/rate-limit'
import { DNS_UNAVAILABLE_MESSAGE, isDnsUnavailable, resolveHost } from '@/lib/resolver'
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
 * e-mail novo, já inscrito ou no limite, para não revelar quem assina; por isso o teto cheio e
 * o envio fora do ar também são respondidos a quem não receberia e-mail.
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
    if (isDnsUnavailable(e)) return NextResponse.json({ error: DNS_UNAVAILABLE_MESSAGE }, { status: 503, headers: { 'Retry-After': '30' } })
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
  const full = () => NextResponse.json({ error: 'Muitos pedidos de monitoramento agora. Tente mais tarde.' }, { status: 503 })
  const failed = () => NextResponse.json({ error: 'Não foi possível enviar a confirmação. Tente novamente.' }, { status: 502 })
  if (confirmFull()) return full()

  let token: string | null = null
  try {
    token = await whenFree(() => store.requestSubscription(email, url, CONSENT_VERSION))
    if (!token) return confirmMail.down ? failed() : NextResponse.json({ ok: true })
    if (!takeConfirmSlot()) {
      await undo(store, token)
      return full()
    }
    const confirmUrl = `${SITE_URL}/api/subscribe/confirm?token=${encodeURIComponent(token)}`
    await sendEmail(email, formatConfirmEmail({ url, confirmUrl }))
    confirmMail.down = false
    return NextResponse.json({ ok: true })
  } catch (e) {
    console.warn('[fracta-web] pedido de monitoramento falhou:', (e as Error).message)
    if (token) {
      confirmMail.down = true
      await undo(store, token)
    }
    return failed()
  }
}

/** Sem e-mail enviado não há pedido: ele não pode contar no limite do destinatário. */
async function undo(store: NonNullable<ReturnType<typeof getStore>>, token: string): Promise<void> {
  try {
    await whenFree(() => store.cancelRequest(token))
  } catch (e) {
    console.warn('[fracta-web] pedido não desfeito:', (e as Error).message) // vence sozinho em 48 h
  }
}
