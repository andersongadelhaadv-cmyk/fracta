import Link from 'next/link'
import { Wordmark } from './Wordmark'
import { CookiePreferencesLink } from './CookieConsent'
import { REPO_URL, ZAP_API_URL, PREVIUSIA_URL } from '@/lib/config'
import { COMPANY_CNPJ, COMPANY_NAME } from '@/lib/contact'

const COLUMNS = [
  {
    title: 'produto',
    links: [
      { href: '/', label: 'Analisar um site' },
      { href: '/mcp', label: 'Editor e terminal' },
      { href: '/docs/api', label: 'API' },
      { href: '/#medimos', label: 'O que medimos' },
      { href: '/blog', label: 'Blog' },
    ],
  },
  {
    title: 'código aberto',
    links: [
      { href: REPO_URL, label: 'Repositório' },
      { href: `${REPO_URL}#readme`, label: 'Documentação' },
      { href: `${REPO_URL}/issues`, label: 'Relatar problema' },
    ],
  },
  // PreviusIA = o ecossistema; ZAP-API é um produto irmão
  {
    title: 'previusia',
    links: [
      { href: PREVIUSIA_URL, label: 'O ecossistema' },
      { href: ZAP_API_URL, label: 'ZAP-API' },
    ],
  },
]

/** Sai do site: repositório, PreviusIA e o redirect /go do ZAP-API. */
const isExternal = (href: string) => /^https?:|^\/go\//.test(href)
/** Área de toque de 24px ou mais (WCAG 2.5.8). */
const LINK = 'inline-block py-1.5 [@media(pointer:coarse)]:py-2.5 hover:text-text'

function FooterLink({ href, label }: { href: string; label: string }) {
  return isExternal(href)
    ? <a href={href} target="_blank" rel="noopener noreferrer" className={LINK}>{label} ↗</a>
    : <Link href={href} className={LINK}>{label}</Link>
}

export function Footer() {
  return (
    <footer className="border-t border-border">
      <div className="mx-auto max-w-content px-5 py-14">
        <div className="grid grid-cols-2 gap-x-6 gap-y-10 md:grid-cols-[1.4fr_1fr_1fr_1fr]">
          <div className="col-span-2 md:col-span-1">
            <Wordmark className="text-lg" />
            <p className="mt-3 max-w-xs text-[15px] leading-relaxed text-muted">
              Scanner gratuito de segurança e LGPD para sites. Regras fixas, código aberto.
            </p>
          </div>
          {COLUMNS.map((c) => (
            <div key={c.title}>
              <p className="font-mono text-xs uppercase tracking-wide text-faint">{c.title}</p>
              <ul className="mt-2 text-[15px] text-muted">
                {c.links.map((l) => <li key={l.href}><FooterLink {...l} /></li>)}
              </ul>
            </div>
          ))}
        </div>

        <div className="mt-12 flex flex-col items-start justify-between gap-3 border-t border-border pt-6 text-sm sm:flex-row sm:items-center">
          <div className="text-faint">
            <p>© {new Date().getFullYear()} PreviusIA · feito no Brasil</p>
            <p className="mt-1 text-[13px]">{COMPANY_NAME} · CNPJ <span className="whitespace-nowrap">{COMPANY_CNPJ}</span></p>
          </div>
          <div className="flex flex-wrap items-center gap-x-6 text-muted">
            <Link href="/privacidade" className={LINK}>Política de Privacidade</Link>
            <CookiePreferencesLink className={`${LINK} [@media(pointer:coarse)]:min-h-11`} />
          </div>
        </div>
      </div>
    </footer>
  )
}
