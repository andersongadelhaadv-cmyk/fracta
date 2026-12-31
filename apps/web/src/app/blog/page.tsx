import type { Metadata } from 'next'
import Link from 'next/link'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'
import { getAllPosts } from '@/lib/blog'
import { social } from '@/lib/seo'

const SITE = 'https://fracta.pro'

export const metadata: Metadata = {
  title: 'Blog — segurança web e LGPD para SaaS',
  description:
    'Guias diretos de segurança web e LGPD para quem constrói SaaS no Brasil: security headers, cookies, HSTS, política de privacidade e o que a ANPD realmente cobra. Sem encheção, com como testar de graça.',
  alternates: { canonical: `${SITE}/blog`, types: { 'application/rss+xml': `${SITE}/rss.xml` } },
  ...social({
    url: `${SITE}/blog`,
    title: 'Blog do Fracta — segurança web e LGPD para SaaS',
    description: 'Guias diretos de segurança web e LGPD para quem constrói SaaS no Brasil.',
  }),
}

function fmtDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString('pt-BR', { day: '2-digit', month: 'short', year: 'numeric', timeZone: 'UTC' })
  } catch {
    return iso
  }
}

export default function BlogIndex() {
  const posts = getAllPosts()

  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      {/* cabeçalho da seção */}
      <section className="relative overflow-hidden border-b border-border">
        <div className="grid-backdrop pointer-events-none absolute inset-0" aria-hidden />
        <div className="relative mx-auto max-w-content px-5 py-16">
          <p className="font-mono text-[13px] uppercase tracking-wide text-accent">blog · segurança &amp; LGPD</p>
          <h1 className="mt-4 max-w-2xl text-balance text-3xl font-semibold leading-[1.1] tracking-tight text-text sm:text-5xl">
            O que medir, o que arrumar e por quê.
          </h1>
          <p className="mt-5 max-w-2xl text-lg leading-relaxed text-muted">
            Segurança web e LGPD explicadas por quem constrói SaaS e responde por dados — sem teoria solta. Cada
            guia mostra <span className="text-text">como testar de graça</span> no seu próprio site.
          </p>
        </div>
      </section>

      {/* lista */}
      <section className="border-b border-border">
        <div className="mx-auto max-w-content px-5 py-12">
          {posts.length === 0 ? (
            <p className="font-mono text-sm text-muted">Em breve.</p>
          ) : (
            <ul className="grid gap-5 md:grid-cols-2">
              {posts.map((post) => (
                <li key={post.slug}>
                  <Link
                    href={`/blog/${post.slug}`}
                    className="group flex h-full flex-col rounded-md border border-border bg-surface p-6 transition-colors hover:border-[var(--accent-line)]"
                  >
                    <div className="flex items-center gap-3 font-mono text-[13px] uppercase tracking-wide text-faint">
                      <span>{fmtDate(post.date)}</span>
                      <span aria-hidden>·</span>
                      <span>{post.readingMinutes} min</span>
                    </div>
                    <h2 className="mt-3 text-xl font-semibold leading-snug text-text group-hover:text-accent">
                      {post.title}
                    </h2>
                    <p className="mt-2 flex-1 text-[15px] leading-relaxed text-muted">{post.description}</p>
                    {post.tags.length > 0 && (
                      <div className="mt-4 flex flex-wrap gap-2">
                        {post.tags.slice(0, 3).map((tag) => (
                          <span key={tag} className="rounded border border-border px-2 py-0.5 font-mono text-[13px] text-muted">
                            {tag}
                          </span>
                        ))}
                      </div>
                    )}
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </div>
      </section>
      </main>
      <Footer />
    </>
  )
}
