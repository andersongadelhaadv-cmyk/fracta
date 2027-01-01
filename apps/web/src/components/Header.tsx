'use client'

import { useEffect, useRef, useState } from 'react'
import Link from 'next/link'
import { usePathname } from 'next/navigation'
import { Wordmark } from '@/components/Wordmark'
import { REPO_URL } from '@/lib/config'

const NAV_LINKS = [
  { href: '/#medimos', label: 'O que medimos' },
  { href: '/mcp', label: 'Editor e terminal' },
  { href: '/docs/api', label: 'API' },
  { href: '/blog', label: 'Blog' },
] as const

export function Header() {
  const pathname = usePathname()
  const current = (href: string) => (pathname === href ? 'page' as const : undefined)
  const [open, setOpen] = useState(false)
  const toggle = useRef<HTMLButtonElement>(null)

  // Esc fecha o menu e devolve o foco ao botão que o abriu.
  useEffect(() => {
    if (!open) return
    const onKey = (e: KeyboardEvent) => {
      if (e.key !== 'Escape') return
      setOpen(false)
      toggle.current?.focus()
    }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [open])

  return (
    <header className="relative mx-auto max-w-content px-5 py-4">
      {/* Toda página tem <main id="conteudo">. */}
      <a
        href="#conteudo"
        className="sr-only focus:not-sr-only focus:absolute focus:left-5 focus:top-3 focus:z-50 focus:rounded-md focus:bg-accent focus:px-4 focus:py-2.5 focus:font-medium focus:text-bg"
      >
        Pular para o conteúdo
      </a>
      <div className="flex h-11 items-center justify-between gap-4">
        <Link href="/" aria-label="Fracta — início" className="flex h-9 items-center"><Wordmark className="text-lg" /></Link>

        {/* desktop nav */}
        <nav aria-label="Principal" className="hidden items-center gap-6 text-[15px] text-muted md:flex">
          {NAV_LINKS.map((l) => (
            <Link key={l.href} href={l.href} aria-current={current(l.href)} className="flex h-9 items-center hover:text-text aria-[current=page]:text-text">
              {l.label}
            </Link>
          ))}
          <a href={REPO_URL} target="_blank" rel="noopener noreferrer" className="flex h-9 items-center hover:text-text">
            GitHub ↗
          </a>
        </nav>

        {/* mobile toggle */}
        <button
          ref={toggle}
          type="button"
          onClick={() => setOpen((v) => !v)}
          aria-expanded={open}
          aria-controls="mobile-nav"
          aria-label={open ? 'Fechar menu' : 'Abrir menu'}
          className="inline-flex h-11 w-11 items-center justify-center rounded border border-border-strong text-muted hover:text-text md:hidden"
        >
          <svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" aria-hidden>
            {open ? (
              <>
                <line x1="5" y1="5" x2="19" y2="19" />
                <line x1="19" y1="5" x2="5" y2="19" />
              </>
            ) : (
              <>
                <line x1="3" y1="7" x2="21" y2="7" />
                <line x1="3" y1="12" x2="21" y2="12" />
                <line x1="3" y1="17" x2="21" y2="17" />
              </>
            )}
          </svg>
        </button>
      </div>

      {/* mobile dropdown */}
      {open && (
        <nav id="mobile-nav" aria-label="Principal" className="mt-3 flex flex-col border-t border-border pt-2 text-base md:hidden">
          {NAV_LINKS.map((l) => (
            <Link key={l.href} href={l.href} aria-current={current(l.href)} onClick={() => setOpen(false)} className="py-3 text-muted hover:text-text aria-[current=page]:text-text">
              {l.label}
            </Link>
          ))}
          <a
            href={REPO_URL}
            target="_blank"
            rel="noopener noreferrer"
            onClick={() => setOpen(false)}
            className="py-3 text-muted hover:text-text"
          >
            GitHub ↗
          </a>
        </nav>
      )}
    </header>
  )
}
