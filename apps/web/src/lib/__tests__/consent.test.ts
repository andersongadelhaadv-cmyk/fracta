import { describe, it, expect } from 'vitest'
import {
  CONSENT_KEY,
  clearGaCookies,
  cookieDomains,
  grantConsent,
  readConsent,
  revokeConsent,
  saveConsent,
  syncAnalytics,
  type BrowserLike,
  type ScriptLike,
} from '../consent'
import { GA4_ID, GA4_SCRIPT_URL, isTrackedPath } from '../ga4'
import { buildCsp } from '../csp'

/**
 * Navegador falso, sem DOM: localStorage em memória, <head> que registra os scripts
 * criados e um pote de cookies que respeita o atributo `domain` (cookie gravado no
 * domínio-pai só some se a remoção também for no domínio-pai, como no browser real).
 */
function fakeBrowser(hostname = 'fracta.pro') {
  const store = new Map<string, string>()
  const appended: ScriptLike[] = []
  type Jar = { name: string; value: string; domain: string | null }
  let jar: Jar[] = []

  const parse = (raw: string) => {
    const [pair, ...attrs] = raw.split(';').map(s => s.trim())
    const eq = pair.indexOf('=')
    const name = pair.slice(0, eq)
    const value = pair.slice(eq + 1)
    let domain: string | null = null
    let expired = false
    for (const a of attrs) {
      const [k, v = ''] = a.split('=')
      const key = k.toLowerCase()
      if (key === 'domain') domain = v.replace(/^\./, '')
      if (key === 'max-age' && Number(v) <= 0) expired = true
      if (key === 'expires' && new Date(v).getTime() < Date.now()) expired = true
    }
    return { name, value, domain, expired }
  }

  const document = {
    title: 'Fracta',
    referrer: '',
    get cookie() {
      return jar.map(c => `${c.name}=${c.value}`).join('; ')
    },
    set cookie(raw: string) {
      const c = parse(raw)
      jar = jar.filter(x => !(x.name === c.name && x.domain === c.domain))
      if (!c.expired) jar.push({ name: c.name, value: c.value, domain: c.domain })
    },
    createElement: (): ScriptLike => ({ src: '', async: false, id: '' }),
    head: { appendChild: (el: ScriptLike) => appended.push(el) },
    querySelector: (sel: string) => (sel === 'script[nonce]' ? { nonce: 'nonce-da-pagina' } : null),
  }

  const w: BrowserLike = {
    localStorage: { getItem: k => store.get(k) ?? null, setItem: (k, v) => void store.set(k, v) },
    location: { hostname, origin: `https://${hostname}` },
    document,
  }
  const events = () =>
    (w.dataLayer ?? []).map(e => Array.from(e as ArrayLike<unknown>)).filter(a => a[0] === 'event' && a[1] === 'page_view')
  const gaScripts = () => appended.filter(s => s.src.includes('googletagmanager.com'))
  /** Planta um cookie como se o servidor/GA o tivesse gravado. */
  const plant = (name: string, domain: string | null) => jar.push({ name, value: 'x', domain })
  return { w, store, appended, gaScripts, events, plant, jarNames: () => jar.map(c => c.name) }
}

describe('GA4 atrás de consentimento', () => {
  it('sem escolha: nenhum script do Google e nenhum dataLayer', () => {
    const b = fakeBrowser()
    expect(readConsent(b.w)).toBeNull()
    expect(syncAnalytics(b.w, '/')).toBe(false)
    expect(b.gaScripts()).toHaveLength(0)
    expect(b.w.dataLayer).toBeUndefined()
    expect(b.w.gtag).toBeUndefined()
  })

  it('"Recusar": nada carrega, nem trocando de rota', () => {
    const b = fakeBrowser()
    revokeConsent(b.w)
    expect(readConsent(b.w)).toBe('denied')
    syncAnalytics(b.w, '/')
    syncAnalytics(b.w, '/blog')
    expect(b.gaScripts()).toHaveLength(0)
    expect(b.w.dataLayer).toBeUndefined()
  })

  it('"Aceitar": gtag.js carrega UMA vez, com nonce, config sem page_view automático e page_view manual por rota', () => {
    const b = fakeBrowser()
    expect(grantConsent(b.w, '/', '?utm_source=x&email=a@b.c')).toBe(true)
    syncAnalytics(b.w, '/blog')
    syncAnalytics(b.w, '/blog/algum-post')

    expect(b.gaScripts()).toHaveLength(1)
    expect(b.gaScripts()[0].src).toBe(GA4_SCRIPT_URL)
    expect(b.gaScripts()[0].nonce).toBe('nonce-da-pagina')

    const entries = (b.w.dataLayer ?? []).map(e => Array.from(e as ArrayLike<unknown>))
    const config = entries.find(a => a[0] === 'config')
    expect(config).toEqual(['config', GA4_ID, expect.objectContaining({ send_page_view: false, allow_google_signals: false })])

    const pv = b.events()
    expect(pv).toHaveLength(3)
    expect(pv.map(a => (a[2] as { page_path: string }).page_path)).toEqual(['/', '/blog', '/blog/algum-post'])
    // Da query, só parâmetro de campanha segue.
    expect((pv[0][2] as { page_location: string }).page_location).toBe('https://fracta.pro/?utm_source=x')
  })

  it('relatório compartilhável: id do /r/<id>, domínio escaneado e referrer interno nunca vão para o Google', () => {
    const b = fakeBrowser()
    b.w.document.title = 'Nota F · cliente-escaneado.com.br'
    b.w.document.referrer = 'https://fracta.pro/r/idanterior999'
    grantConsent(b.w, '/r/abc123segredo')

    const entries = (b.w.dataLayer ?? []).map(e => Array.from(e as ArrayLike<unknown>))
    // O `set` higienizado vem ANTES do `config`: os eventos automáticos do gtag
    // (user_engagement, scroll) herdam este endereço, não o location.href cru.
    const iSet = entries.findIndex(a => a[0] === 'set')
    const iConfig = entries.findIndex(a => a[0] === 'config')
    expect(iSet).toBeGreaterThan(-1)
    expect(iSet).toBeLessThan(iConfig)
    expect(entries[iSet][1]).toEqual({
      page_location: 'https://fracta.pro/r/[id]',
      page_path: '/r/[id]',
      page_title: 'Relatório compartilhado · Fracta',
      page_referrer: 'https://fracta.pro/r/[id]',
    })

    const tudo = JSON.stringify(entries)
    expect(tudo).not.toContain('abc123segredo')
    expect(tudo).not.toContain('idanterior999')
    expect(tudo).not.toContain('cliente-escaneado')
  })

  it('saindo de /r/<id> antes de o título novo ser aplicado: o título do relatório não vaza', () => {
    const b = fakeBrowser()
    b.w.document.title = 'Nota F · cliente-escaneado.com.br'
    grantConsent(b.w, '/r/abc123segredo')
    syncAnalytics(b.w, '/blog') // título ainda é o do relatório
    expect(JSON.stringify(b.w.dataLayer)).not.toContain('cliente-escaneado')
    const last = b.events().at(-1)?.[2] as { page_title: string }
    expect(last.page_title).toBe('Fracta')
  })

  it('troca de rota atualiza o `set` antes de cada page_view', () => {
    const b = fakeBrowser()
    grantConsent(b.w, '/r/abc123segredo')
    b.w.document.title = 'Blog · Fracta'
    syncAnalytics(b.w, '/blog')
    const entries = (b.w.dataLayer ?? []).map(e => Array.from(e as ArrayLike<unknown>))
    const last = entries.slice(-2)
    expect(last[0][0]).toBe('set')
    expect((last[0][1] as { page_location: string }).page_location).toBe('https://fracta.pro/blog')
    expect(last[1].slice(0, 2)).toEqual(['event', 'page_view'])
  })

  it('rota fora da lista pública (ex.: área logada): nada carrega mesmo com aceite gravado', () => {
    const b = fakeBrowser()
    saveConsent(b.w, true)
    for (const p of ['/painel', '/app/conta', '/login', '/admin', '/api/scan']) {
      expect(isTrackedPath(p)).toBe(false)
      expect(syncAnalytics(b.w, p)).toBe(false)
    }
    expect(b.gaScripts()).toHaveLength(0)
    expect(b.w.dataLayer).toBeUndefined()
  })

  it('revogação: apaga _ga e _ga_* no host e no domínio-pai, manda consent denied e para o envio', () => {
    const b = fakeBrowser('www.fracta.pro')
    grantConsent(b.w, '/')
    b.plant('_ga', 'fracta.pro') // gravado pelo GA no domínio-pai (cookie_domain auto)
    b.plant(`_ga_${GA4_ID.slice(2)}`, 'fracta.pro')
    b.plant('_ga', null) // cópia só do host
    b.plant('outro', null) // cookie que não é do GA: fica

    const apagados = revokeConsent(b.w)
    expect(apagados.sort()).toEqual(['_ga', `_ga_${GA4_ID.slice(2)}`].sort())
    expect(b.jarNames()).toEqual(['outro'])

    const entries = (b.w.dataLayer ?? []).map(e => Array.from(e as ArrayLike<unknown>))
    expect(entries).toContainEqual(['consent', 'update', expect.objectContaining({ analytics_storage: 'denied' })])
    expect(b.w[`ga-disable-${GA4_ID}`]).toBe(true)

    // Depois de revogar, trocar de rota não manda mais page_view.
    const antes = b.events().length
    syncAnalytics(b.w, '/blog')
    expect(b.events().length).toBe(antes)
  })

  it('domínios de cookie: host e cada domínio-pai', () => {
    expect(cookieDomains('www.fracta.pro')).toEqual(['www.fracta.pro', 'fracta.pro'])
    expect(cookieDomains('fracta.pro')).toEqual(['fracta.pro'])
  })

  it('clearGaCookies sem cookies do GA não apaga nada', () => {
    const b = fakeBrowser()
    b.plant('outro', null)
    expect(clearGaCookies(b.w)).toEqual([])
    expect(b.jarNames()).toEqual(['outro'])
  })

  it('valor corrompido no localStorage = sem escolha', () => {
    const b = fakeBrowser()
    b.store.set(CONSENT_KEY, '{quebrado')
    expect(readConsent(b.w)).toBeNull()
    expect(syncAnalytics(b.w, '/')).toBe(false)
  })
})

describe('CSP com GA4', () => {
  const csp = buildCsp('N0NCE')
  const directive = (name: string) => csp.split('; ').find(d => d.startsWith(`${name} `)) ?? ''

  it('script-src continua só self + nonce (gtag.js entra pelo nonce, sem host liberado)', () => {
    expect(directive('script-src')).toBe(`script-src 'self' 'nonce-N0NCE'`)
  })

  it('libera só os coletores do GA4 em connect-src e img-src', () => {
    expect(directive('connect-src')).toBe(
      `connect-src 'self' https://*.google-analytics.com https://*.analytics.google.com https://www.googletagmanager.com`,
    )
    expect(directive('img-src')).toBe(`img-src 'self' data: https://*.google-analytics.com https://www.googletagmanager.com`)
    expect(csp).not.toMatch(/\*\.google\.com|doubleclick|unsafe-eval/)
    expect(directive('default-src')).toBe(`default-src 'self'`)
  })
})
