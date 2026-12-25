import { describe, it, expect } from 'vitest'
import { readFileSync, readdirSync } from 'node:fs'
import { join } from 'node:path'
import matter from 'gray-matter'
import { buildRss, lastChange, relatedPosts, type PostRef } from '../blog-feed'

const dir = join(__dirname, '../../../content/blog')
const files = readdirSync(dir).map((f) => matter(readFileSync(join(dir, f), 'utf8')))
const posts = files.map((f) => f.data as PostRef)
const slugs = new Set(posts.map((p) => p.slug))

describe('blog: relacionados e RSS', () => {
  it('todo artigo recebe 3 relacionados distintos, sem apontar para si mesmo', () => {
    for (const p of posts) {
      const r = relatedPosts(p, posts).map((x) => x.slug)
      expect(new Set(r).size).toBe(3)
      expect(r).not.toContain(p.slug)
    }
  })

  it('prioriza tags em comum', () => {
    const mk = (slug: string, tags: string[]): PostRef => ({ slug, tags, title: '', description: '', date: '2026-01-01' })
    expect(relatedPosts(mk('x', ['a', 'b']), [mk('c', []), mk('d', ['a']), mk('e', ['a', 'b'])]).map((p) => p.slug)).toEqual(['e', 'd', 'c'])
  })

  it('RSS escapa caracteres especiais e lista todos os artigos', () => {
    const rss = buildRss([{ slug: 's', title: 'A & <b>', description: '"q"', date: '2026-06-30', tags: [] }], 'https://x.test')
    expect(rss).toContain('<title>A &amp; &lt;b&gt;</title>')
    expect(rss).toContain('&quot;q&quot;')
    expect(rss).toContain('Tue, 30 Jun 2026')
    expect(buildRss(posts, 'https://x.test').match(/<item>/g)).toHaveLength(posts.length)
  })

  it('usa a data de atualização quando existe', () => {
    expect(lastChange({ date: '2026-01-01', updated: '2026-02-01' })).toBe('2026-02-01')
    expect(lastChange({ date: '2026-01-01' })).toBe('2026-01-01')
  })
})

describe('blog: conteúdo', () => {
  it('links internos apontam para artigos que existem', () => {
    for (const f of files) {
      for (const [, slug] of f.content.matchAll(/\]\(\/blog\/([^)#]+)/g)) expect(slugs, `${f.data.slug} → ${slug}`).toContain(slug)
    }
  })

  it('nenhum artigo afirma que o Fracta é 100% adequado à LGPD', () => {
    for (const f of files) expect(f.content, f.data.slug).not.toMatch(/100% adequad/i)
  })
})
