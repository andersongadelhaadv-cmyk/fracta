import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'
import { ScanForm } from '@/components/ScanForm'
import { getAllPosts, getAllSlugs, getPostBySlug } from '@/lib/blog'
import { lastChange, relatedPosts } from '@/lib/blog-feed'

const SITE = 'https://fracta.pro'

export function generateStaticParams() {
  return getAllSlugs().map((slug) => ({ slug }))
}

export async function generateMetadata({ params }: { params: Promise<{ slug: string }> }): Promise<Metadata> {
  const { slug } = await params
  const post = await getPostBySlug(slug)
  if (!post) return { title: 'Artigo não encontrado' }
  const url = `${SITE}/blog/${post.slug}`
  return {
    title: post.seoTitle ?? post.title,
    description: post.description,
    keywords: post.tags,
    alternates: { canonical: url, types: { 'application/rss+xml': `${SITE}/rss.xml` } },
    openGraph: {
      type: 'article',
      url,
      title: post.title,
      description: post.description,
      publishedTime: post.date,
      modifiedTime: lastChange(post),
      authors: [post.author],
      images: [{ url: `${url}/opengraph-image`, width: 1200, height: 630, alt: post.title }],
    },
    twitter: {
      card: 'summary_large_image',
      title: post.title,
      description: post.description,
    },
  }
}

function fmtDate(iso: string): string {
  try {
    return new Date(iso).toLocaleDateString('pt-BR', { day: '2-digit', month: 'long', year: 'numeric', timeZone: 'UTC' })
  } catch {
    return iso
  }
}

export default async function ArticlePage({ params }: { params: Promise<{ slug: string }> }) {
  const { slug } = await params
  const post = await getPostBySlug(slug)
  if (!post) notFound()

  const url = `${SITE}/blog/${post.slug}`
  const jsonLd = {
    '@context': 'https://schema.org',
    '@type': 'Article',
    headline: post.title,
    description: post.description,
    image: `${url}/opengraph-image`,
    datePublished: post.date,
    dateModified: lastChange(post),
    author: { '@type': 'Person', name: post.author },
    publisher: {
      '@type': 'Organization',
      name: 'Fracta',
      logo: { '@type': 'ImageObject', url: `${SITE}/brand/og.png` },
    },
    mainEntityOfPage: { '@type': 'WebPage', '@id': url },
    keywords: post.tags.join(', '),
    inLanguage: 'pt-BR',
  }
  const breadcrumb = {
    '@context': 'https://schema.org',
    '@type': 'BreadcrumbList',
    itemListElement: [
      { '@type': 'ListItem', position: 1, name: 'Fracta', item: SITE },
      { '@type': 'ListItem', position: 2, name: 'Blog', item: `${SITE}/blog` },
      { '@type': 'ListItem', position: 3, name: post.title, item: url },
    ],
  }
  const related = relatedPosts(post, getAllPosts())

  return (
    <>
      <script type="application/ld+json" dangerouslySetInnerHTML={{ __html: JSON.stringify([jsonLd, breadcrumb]) }} />
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      <article className="mx-auto max-w-2xl px-5 py-10">
        {/* breadcrumb */}
        <nav className="font-mono text-[13px] text-faint">
          <Link href="/blog" className="hover:text-accent">blog</Link>
          <span className="mx-2" aria-hidden>/</span>
          <span className="text-muted">{post.tags[0] ?? 'artigo'}</span>
        </nav>

        <h1 className="mt-5 text-3xl font-semibold leading-tight tracking-tight text-text sm:text-4xl">
          {post.title}
        </h1>

        <div className="mt-4 flex flex-wrap items-center gap-3 font-mono text-[13px] text-faint">
          <span>{post.author}</span>
          <span aria-hidden>·</span>
          <time dateTime={post.date}>{fmtDate(post.date)}</time>
          {lastChange(post) !== post.date && (
            <>
              <span aria-hidden>·</span>
              <span>
                atualizado em <time dateTime={lastChange(post)}>{fmtDate(lastChange(post))}</time>
              </span>
            </>
          )}
          <span aria-hidden>·</span>
          <span>{post.readingMinutes} min de leitura</span>
        </div>

        <div className="prose mt-10" dangerouslySetInnerHTML={{ __html: post.html }} />

        {/* CTA — converte leitura em scan */}
        <aside className="mt-14 rounded-md border border-[var(--accent-line)] bg-surface p-6">
          <p className="font-mono text-[13px] uppercase tracking-wide text-accent">teste agora · grátis</p>
          <p className="mt-3 text-base text-text">
            Veja a nota A–F do <span className="text-text">seu</span> site em segundos.
          </p>
          <p className="mt-1 text-[15px] text-muted">
            Conexão segura, cookies e sinais de LGPD. Sem cadastro.
          </p>
          <div className="mt-5">
            <ScanForm />
          </div>
        </aside>

        <nav aria-labelledby="leia-tambem" className="mt-14">
          <h2 id="leia-tambem" className="font-mono text-[13px] uppercase tracking-wide text-accent">leia também</h2>
          <ul className="mt-4 divide-y divide-border border-y border-border">
            {related.map((p) => (
              <li key={p.slug}>
                <Link href={`/blog/${p.slug}`} className="block py-4 text-base text-text hover:text-accent">
                  {p.title}
                </Link>
              </li>
            ))}
          </ul>
        </nav>
      </article>
      </main>
      <Footer />
    </>
  )
}
