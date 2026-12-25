/** Funções puras do blog (sem fs), usadas pela página do artigo, pelo RSS e pelos testes. */

export interface PostRef {
  slug: string
  title: string
  description: string
  date: string
  updated?: string
  tags: string[]
}

/** Data da última mudança real do artigo (YYYY-MM-DD). */
export function lastChange(post: Pick<PostRef, 'date' | 'updated'>): string {
  return post.updated ?? post.date
}

/** Artigos com mais tags em comum; completa com os demais. Ordem estável: não muda a cada visita. */
export function relatedPosts<T extends PostRef>(current: PostRef, all: T[], limit = 3): T[] {
  const tags = new Set(current.tags)
  const common = (p: PostRef) => p.tags.filter((t) => tags.has(t)).length
  return all
    .filter((p) => p.slug !== current.slug)
    .sort((a, b) => common(b) - common(a) || (a.slug < b.slug ? -1 : 1))
    .slice(0, limit)
}

function xml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;')
}

/** Feed RSS 2.0 com o resumo de cada artigo. */
export function buildRss(posts: PostRef[], site: string): string {
  const items = posts
    .map((p) => {
      const url = `${site}/blog/${p.slug}`
      return `<item><title>${xml(p.title)}</title><link>${url}</link><guid>${url}</guid><pubDate>${new Date(p.date).toUTCString()}</pubDate><description>${xml(p.description)}</description></item>`
    })
    .join('\n')
  return `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0" xmlns:atom="http://www.w3.org/2005/Atom"><channel>
<title>Blog do Fracta</title><link>${site}/blog</link>
<description>Segurança web e LGPD para quem constrói SaaS.</description><language>pt-BR</language>
<atom:link href="${site}/rss.xml" rel="self" type="application/rss+xml"/>
${items}
</channel></rss>
`
}
