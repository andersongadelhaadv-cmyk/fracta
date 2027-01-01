'use client'

import { useCallback, useEffect, useRef, useState, useSyncExternalStore } from 'react'
import { usePathname } from 'next/navigation'
import Link from 'next/link'
import { GA4_ENABLED, isTrackedPath } from '@/lib/ga4'
import {
  CONSENT_KEY,
  OPEN_CONSENT_EVENT,
  onExternalConsentChange,
  grantConsent,
  readConsent,
  revokeConsent,
  syncAnalytics,
  type BrowserLike,
} from '@/lib/consent'

const browser = () => window as unknown as BrowserLike

const choiceListeners = new Set<() => void>()
function subscribeChoice(cb: () => void) {
  // Escolha feita em outra aba: se lá recusaram, esta aba desliga o GA4 que já tinha
  // carregado (senão seguiria enviando e regravando o _ga) e só então re-renderiza.
  const onStorage = (e: StorageEvent) => {
    if (e.key !== null && e.key !== CONSENT_KEY) return
    onExternalConsentChange(browser())
    cb()
  }
  choiceListeners.add(cb)
  window.addEventListener('storage', onStorage)
  return () => {
    choiceListeners.delete(cb)
    window.removeEventListener('storage', onStorage)
  }
}
const notifyChoice = () => choiceListeners.forEach(cb => cb())
const readChoice = () => readConsent(browser()) ?? 'nenhuma'

/** Mesmo estilo para Aceitar e Recusar: nenhuma opção é "a certa" visualmente. */
const BTN =
  'min-h-10 [@media(pointer:coarse)]:min-h-11 whitespace-nowrap rounded-md border border-[var(--field-border)] bg-surface-2 px-4 text-sm font-medium text-text hover:border-accent hover:text-accent'

/**
 * Aviso de cookies de análise (GA4): barra `sticky` no fim do documento. Ocupa o próprio espaço,
 * então nunca cobre o rodapé de vez, e aparecer não empurra o que já está na tela.
 * Só aparece sozinho nas rotas públicas medidas
 * (lista de permissão em `lib/ga4.ts`); pelo link do rodapé, abre em qualquer página. O gtag.js só é baixado DEPOIS do aceite.
 */
export function CookieConsent() {
  const pathname = usePathname()
  // A escolha gravada (localStorage) lida como "loja externa": no servidor é 'ssr'
  // (o aviso não vai no HTML), no navegador é a escolha real ou 'nenhuma'.
  const choice = useSyncExternalStore(subscribeChoice, readChoice, () => 'ssr')
  const [reopened, setReopened] = useState(false)
  const [custom, setCustom] = useState(false)
  const [saved, setSaved] = useState(false) // só para leitor de tela
  const opener = useRef<HTMLElement | null>(null)
  const [analytics, setAnalytics] = useState(false) // caixa de análise começa DESMARCADA

  // Montagem e cada troca de rota: sem aceite, não faz nada.
  useEffect(() => {
    if (!GA4_ENABLED || !isTrackedPath(pathname)) return
    syncAnalytics(browser(), pathname, window.location.search)
  }, [pathname])

  // Link "Preferências de cookies" reabre o aviso mostrando a escolha atual.
  useEffect(() => {
    const reopen = () => {
      // No Safari, clicar num botão não lhe dá foco: o ativo é o body, que não serve de volta.
      const active = document.activeElement as HTMLElement | null
      opener.current = active === document.body ? null : active
      setSaved(false)
      setAnalytics(readConsent(browser()) === 'granted')
      setCustom(true)
      setReopened(true)
    }
    window.addEventListener(OPEN_CONSENT_EVENT, reopen)
    return () => window.removeEventListener(OPEN_CONSENT_EVENT, reopen)
  }, [])

  const decide = useCallback(
    (accept: boolean) => {
      const w = browser()
      if (accept) grantConsent(w, pathname, window.location.search)
      else revokeConsent(w)
      notifyChoice()
      setReopened(false)
      setCustom(false)
      setSaved(true)
      // O botão clicado some: sem isto, o foco cairia no começo da página.
      const back = opener.current ?? document.getElementById('conteudo')
      opener.current = null
      back?.focus({ preventScroll: true })
    },
    [pathname],
  )

  // Fora das rotas medidas o aviso não aparece sozinho, mas o link do rodapé sempre o abre:
  // rever a escolha vale em qualquer página. O aceite ali só grava; `syncAnalytics` barra o GA4.
  const open = reopened || (choice === 'nenhuma' && isTrackedPath(pathname))
  if (!GA4_ENABLED) return null
  // Sempre montado: leitor de tela só anuncia o texto que entra num status já existente.
  const status = <p role="status" className="sr-only">{saved ? 'Preferência de cookies salva.' : ''}</p>

  return (
    <>
    {status}
    {open && <div
      role="region"
      aria-live="polite"
      aria-label="Preferências de cookies"
      className="consent-bar sticky bottom-0 z-40 border-t border-border-strong bg-surface"
    >
      <div className="mx-auto flex max-w-content flex-col gap-2.5 px-5 py-3 lg:flex-row lg:items-center lg:gap-8">
      <p className="text-[13px] leading-snug text-muted lg:flex-1 lg:text-sm">
        Usamos o <span className="text-text">Google Analytics</span> só se você permitir, para contar visitas.
        Nada é enviado ao Google antes da sua escolha.{' '}
        <Link href="/privacidade" className="whitespace-nowrap text-accent underline underline-offset-2 hover:no-underline">Política de Privacidade</Link>
      </p>

      {custom && (
        <label className="flex min-h-6 items-center gap-2 text-sm text-text">
          <input
            type="checkbox"
            autoFocus // a caixa vem antes dos botões: é por ela que a escolha começa
            checked={analytics}
            onChange={e => setAnalytics(e.target.checked)}
            className="h-4 w-4 accent-[var(--accent)]"
          />
          Cookies de análise (Google Analytics)
        </label>
      )}

      <div className="flex flex-wrap items-center gap-3 lg:flex-nowrap">
        <button type="button" className={BTN} onClick={() => decide(false)}>Recusar</button>
        <button type="button" className={BTN} onClick={() => decide(true)}>Aceitar</button>
        {custom ? (
          <button type="button" className={BTN} onClick={() => decide(analytics)}>Salvar escolha</button>
        ) : (
          <button
            type="button"
            className="min-h-10 [@media(pointer:coarse)]:min-h-11 px-1 text-sm text-muted underline underline-offset-2 hover:text-text"
            onClick={() => setCustom(true)}
          >
            Escolher
          </button>
        )}
      </div>
      </div>
    </div>}
    </>
  )
}

/** Link do rodapé para rever a escolha a qualquer momento. */
export function CookiePreferencesLink({ className }: { className?: string }) {
  if (!GA4_ENABLED) return null
  return (
    <button
      type="button"
      className={className}
      onClick={() => window.dispatchEvent(new Event(OPEN_CONSENT_EVENT))}
    >
      Preferências de cookies
    </button>
  )
}
