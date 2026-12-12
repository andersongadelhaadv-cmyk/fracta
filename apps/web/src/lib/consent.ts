/**
 * Consentimento de cookies de análise (GA4) — lógica pura, sem React.
 *
 * Regra da frota: NADA vai para o Google antes do aceite. Sem escolha, ou com
 * "Recusar", nenhum script é criado e nenhuma requisição sai. Tudo aqui recebe o
 * "navegador" como parâmetro para ser testável sem DOM (o app não tem jsdom).
 */
import {
  GA4_ENABLED,
  GA4_ID,
  GA4_SCRIPT_URL,
  campaignQuery,
  isTrackedPath,
  sanitizePath,
  sanitizeReferrer,
  sanitizeTitle,
} from './ga4'

/** Chave no localStorage. Versionada: mudar a finalidade do consentimento = nova versão. */
export const CONSENT_KEY = 'fracta:consentimento:v1'

/** Evento que reabre o aviso (link "Preferências de cookies"). */
export const OPEN_CONSENT_EVENT = 'fracta:abrir-consentimento'

export type ConsentState = 'granted' | 'denied' | null

export interface ScriptLike {
  src: string
  async: boolean
  nonce?: string
  id: string
}

/** O mínimo de `window` que este módulo usa. No browser, passa-se o próprio `window`. */
export interface BrowserLike {
  localStorage: { getItem(k: string): string | null; setItem(k: string, v: string): void }
  location: { hostname: string; origin: string }
  document: {
    cookie: string
    title: string
    referrer?: string
    createElement(tag: 'script'): ScriptLike
    head: { appendChild(el: ScriptLike): unknown }
    querySelector(sel: string): { nonce?: string } | null
  }
  dataLayer?: unknown[]
  gtag?: (...args: unknown[]) => void
  [key: string]: unknown
}

const LOADED_FLAG = '__fractaGa4Loaded'
const SCRIPT_ID = 'fracta-ga4'
const REPORT_TITLE = '__fractaUltimoTituloRelatorio'

export function readConsent(w: BrowserLike): ConsentState {
  try {
    const raw = w.localStorage.getItem(CONSENT_KEY)
    if (!raw) return null
    const parsed = JSON.parse(raw) as { analytics?: unknown }
    if (parsed.analytics === true) return 'granted'
    if (parsed.analytics === false) return 'denied'
    return null
  } catch {
    // localStorage bloqueado ou valor corrompido = sem escolha (nada carrega).
    return null
  }
}

export function saveConsent(w: BrowserLike, analytics: boolean): void {
  try {
    w.localStorage.setItem(CONSENT_KEY, JSON.stringify({ analytics, at: new Date().toISOString() }))
  } catch {
    // Sem armazenamento: a escolha vale só para esta página.
  }
}

/**
 * Carrega o gtag.js UMA vez. Só deve ser chamada com consentimento dado.
 * `page` (higienizado) é fixado ANTES do `js`, para nenhum hit sair com a URL crua.
 */
export function loadGa4(w: BrowserLike, page?: Record<string, string>): boolean {
  if (!GA4_ENABLED || w[LOADED_FLAG]) return false
  w[LOADED_FLAG] = true

  const dataLayer = (w.dataLayer = w.dataLayer ?? [])
  // O gtag.js só processa entradas que são o objeto `arguments` — não troque por array.
  w.gtag = function gtag() {
    dataLayer.push(arguments)
  }
  w.gtag('consent', 'default', {
    analytics_storage: 'granted',
    ad_storage: 'denied',
    ad_user_data: 'denied',
    ad_personalization: 'denied',
  })
  // Antes do js, não só do config: ao processar o js o gtag.js já manda um page_view sozinho, com
  // document.location e document.referrer crus (medido em 12/12/2026 com o script real). O
  // send_page_view do config chega tarde para esse envio.
  if (page) w.gtag('set', page)
  w.gtag('set', { send_page_view: false })
  w.gtag('js', new Date())
  w.gtag('config', GA4_ID, {
    send_page_view: false,
    allow_google_signals: false,
    allow_ad_personalization_signals: false,
  })

  const s = w.document.createElement('script')
  s.id = SCRIPT_ID
  s.async = true
  s.src = GA4_SCRIPT_URL
  // CSP do site é por nonce: o gtag.js usa o mesmo nonce dos scripts do Next.
  const nonce = w.document.querySelector('script[nonce]')?.nonce
  if (nonce) s.nonce = nonce
  w.document.head.appendChild(s)
  return true
}

/**
 * Endereço, título e origem JÁ HIGIENIZADOS da página atual.
 *
 * Vão por `gtag('set', …)` e não só no page_view: os eventos automáticos do gtag
 * (user_engagement, scroll, clique de saída) usariam `location.href` e `document.title`
 * crus — e em `/r/<id>` isso entregaria ao Google o id do relatório e o domínio escaneado.
 */
export function pageFields(w: BrowserLike, pathname: string, search = '') {
  const path = sanitizePath(pathname)
  // Na navegação interna o effect pode rodar antes de o título novo ser aplicado:
  // saindo de /r/<id>, o título ainda seria "Nota F · dominio". Guarda o título cru
  // do relatório e, se ele reaparecer em outra rota, manda um genérico.
  let title = w.document.title
  if (pathname.startsWith('/r/')) w[REPORT_TITLE] = title
  else if (title && title === w[REPORT_TITLE]) title = 'Fracta'
  return {
    page_location: `${w.location.origin}${path}${campaignQuery(search)}`,
    page_path: path,
    page_title: sanitizeTitle(pathname, title),
    page_referrer: sanitizeReferrer(w.location.origin, w.document.referrer ?? ''),
  }
}

/** page_view manual (o `config` vai com send_page_view: false). */
export function trackPageView(w: BrowserLike, pathname: string, search = ''): boolean {
  if (!w[LOADED_FLAG] || !w.gtag) return false
  if (readConsent(w) !== 'granted' || !isTrackedPath(pathname)) return false
  const fields = pageFields(w, pathname, search)
  w.gtag('set', fields)
  w.gtag('event', 'page_view', fields)
  return true
}

/**
 * Chamado na montagem e a cada troca de rota. Sem consentimento ou fora das rotas
 * públicas: não faz nada (nenhum script, nenhum dataLayer).
 */
export function syncAnalytics(w: BrowserLike, pathname: string, search = ''): boolean {
  if (!GA4_ENABLED || !isTrackedPath(pathname) || readConsent(w) !== 'granted') return false
  loadGa4(w, pageFields(w, pathname, search))
  return trackPageView(w, pathname, search)
}

/** "Aceitar": grava o aceite e só então carrega o GA4 e envia o page_view da página atual. */
export function grantConsent(w: BrowserLike, pathname: string, search = ''): boolean {
  saveConsent(w, true)
  // Revogou e aceitou de novo na mesma página: reabre o envio.
  w[`ga-disable-${GA4_ID}`] = false
  if (w[LOADED_FLAG] && w.gtag) w.gtag('consent', 'update', { analytics_storage: 'granted' })
  return syncAnalytics(w, pathname, search)
}

/** Domínios onde o GA pode ter gravado cookie: o host e cada domínio-pai (mín. 2 rótulos). */
export function cookieDomains(hostname: string): string[] {
  const labels = hostname.split('.').filter(Boolean)
  const out: string[] = []
  for (let i = 0; i <= labels.length - 2; i++) out.push(labels.slice(i).join('.'))
  return out
}

/** Apaga `_ga` e `_ga_*` no host (cookie sem domínio) e em cada domínio-pai. Devolve os nomes apagados. */
export function clearGaCookies(w: BrowserLike): string[] {
  const names = w.document.cookie
    .split(';')
    .map(c => c.split('=')[0]?.trim() ?? '')
    .filter(n => n === '_ga' || n.startsWith('_ga_'))
  const unique = [...new Set(names)]
  const expire = 'expires=Thu, 01 Jan 1970 00:00:00 GMT; max-age=0; path=/'
  for (const name of unique) {
    w.document.cookie = `${name}=; ${expire}`
    for (const domain of cookieDomains(w.location.hostname)) {
      w.document.cookie = `${name}=; ${expire}; domain=.${domain}`
    }
  }
  return unique
}

/** "Recusar" depois de ter aceitado: grava a recusa, desliga o envio e apaga os cookies. */
export function revokeConsent(w: BrowserLike): string[] {
  saveConsent(w, false)
  return stopGa4(w)
}

/**
 * Recusa feita em OUTRA aba (evento `storage`). Sem isto, a aba que já tinha carregado
 * o gtag seguia enviando eventos e regravando o `_ga` que a outra aba acabou de apagar.
 *
 * Não regrava a escolha no localStorage (só desliga esta aba): regravar dispararia
 * `storage` de volta nas outras abas, num pingue-pongue sem fim.
 */
export function onExternalConsentChange(w: BrowserLike): boolean {
  if (readConsent(w) !== 'denied') return false
  if (!w[LOADED_FLAG] || w[`ga-disable-${GA4_ID}`] === true) return false
  stopGa4(w)
  return true
}

/** Desliga o GA4 nesta página: consent denied, opt-out oficial e remoção dos cookies. */
function stopGa4(w: BrowserLike): string[] {
  if (w.gtag) {
    w.gtag('consent', 'update', {
      analytics_storage: 'denied',
      ad_storage: 'denied',
      ad_user_data: 'denied',
      ad_personalization: 'denied',
    })
  }
  // Opt-out oficial do gtag: com isto ele não envia mais nada nesta página
  // (nem os pings sem cookie do Consent Mode).
  w[`ga-disable-${GA4_ID}`] = true
  return clearGaCookies(w)
}
