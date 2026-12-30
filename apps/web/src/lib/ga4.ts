/**
 * Google Analytics 4 do site público (fracta.pro) — constantes e regras de rota.
 *
 * O ID de medição é PÚBLICO por natureza (vai no endereço do gtag.js que o navegador
 * baixa), por isso mora aqui como constante e não em variável de ambiente. Nada de
 * `process.env.X || "G-..."`: o fallback viraria o valor de produção em silêncio.
 *
 * Desligar o GA4 = `GA4_ENABLED = false`. Isso apaga o banner, o carregamento e as
 * liberações de CSP de uma vez (o middleware lê a mesma flag).
 *
 * Este módulo é importado pelo middleware (edge): não pode importar nada de Node nem de React.
 */

/** ID de medição da propriedade 569374845. Público — não é segredo. */
export const GA4_ID = 'G-WTXNZEETT1'

/** Flag única de liga/desliga do GA4 (banner + gtag + CSP). */
export const GA4_ENABLED = true

/** Endereço do gtag.js — carregado com o NONCE da página, sem liberar o host em script-src. */
export const GA4_SCRIPT_URL = `https://www.googletagmanager.com/gtag/js?id=${GA4_ID}`

/**
 * Liberações MÍNIMAS de CSP para o GA4 funcionar depois do aceite.
 *
 * - script-src: NADA. O gtag.js entra pelo nonce da própria página. Liberar o host
 *   googletagmanager.com em script-src abriria um bypass conhecido (qualquer contêiner
 *   GTM de terceiro passaria a executar no fracta.pro).
 * - connect-src: os coletores do GA4 (`/g/collect`) em *.google-analytics.com e
 *   *.analytics.google.com, e www.googletagmanager.com (pings de diagnóstico do tag).
 *   Mais estreito que a lista oficial do Google (que traz `*.google.com` inteiro).
 * - img-src: fallback de envio por pixel quando sendBeacon/fetch não estão disponíveis.
 *
 * Google Signals e recursos de Ads ficam DESLIGADOS no `config` — por isso doubleclick
 * e google.com não entram.
 */
export const GA4_CSP = {
  connect: ['https://*.google-analytics.com', 'https://*.analytics.google.com', 'https://www.googletagmanager.com'],
  img: ['https://*.google-analytics.com', 'https://www.googletagmanager.com'],
} as const

/**
 * Rotas públicas que podem ser medidas. É uma LISTA DE PERMISSÃO de propósito: rota
 * nova (inclusive qualquer área logada futura) fica fora do GA4 e sem banner até
 * alguém incluí-la aqui. Falha para o lado seguro.
 */
const TRACKED_EXACT = new Set(['/', '/blog', '/docs/api', '/mcp', '/privacidade'])
const TRACKED_PREFIX = ['/blog/', '/r/']

export function isTrackedPath(pathname: string | null | undefined): boolean {
  if (!pathname) return false
  const p = pathname.length > 1 ? pathname.replace(/\/+$/, '') : pathname
  if (TRACKED_EXACT.has(p)) return true
  return TRACKED_PREFIX.some(prefix => p.startsWith(prefix) && p.length > prefix.length)
}

/**
 * Caminho que vai para o GA4. O relatório compartilhável `/r/<id>` é um link-capacidade
 * (quem tem o id lê o relatório): o id nunca sai para o Google.
 */
export function sanitizePath(pathname: string): string {
  if (pathname.startsWith('/r/')) return '/r/[id]'
  return pathname
}

/**
 * Título que vai para o GA4. O de `/r/<id>` traz a nota e o domínio escaneado
 * ("Nota F · cliente.com.br"): troca por um título genérico.
 */
export function sanitizeTitle(pathname: string, title: string): string {
  if (pathname.startsWith('/r/')) return 'Relatório compartilhado · Fracta'
  return title
}

/**
 * Origem da visita. Se vier do próprio site e de rota pública, passa pelo mesmo filtro
 * de caminho (senão um `/r/<id>` anterior vazaria como referrer). Senão, só a origem.
 */
export function sanitizeReferrer(siteOrigin: string, referrer: string): string {
  if (!referrer) return ''
  try {
    const u = new URL(referrer)
    // Só origem + caminho público higienizado; sem query nem fragmento. Caminho interno
    // fora da lista pública (ex.: área logada futura) vira só a origem.
    if (u.origin === siteOrigin && isTrackedPath(u.pathname)) return `${u.origin}${sanitizePath(u.pathname)}`
    return `${u.origin}/`
  } catch {
    return ''
  }
}

/** Da query, só parâmetros de campanha (utm_*) seguem para o GA4. */
export function campaignQuery(search: string): string {
  const params = new URLSearchParams(search.startsWith('?') ? search.slice(1) : search)
  const kept = new URLSearchParams()
  params.forEach((value, key) => {
    if (/^utm_[a-z]+$/i.test(key)) kept.append(key, value)
  })
  const s = kept.toString()
  return s ? `?${s}` : ''
}
