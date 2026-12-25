import type { MetadataRoute } from 'next'
import { getAllPosts } from '@/lib/blog'
import { lastChange } from '@/lib/blog-feed'

const SITE = 'https://fracta.pro'

/**
 * Sitemap dinâmico. Home + institucional + todos os artigos do blog.
 * `lastModified` só onde a data é real (artigos); data fixa desatualizada faz o Google ignorar o campo.
 */
export default function sitemap(): MetadataRoute.Sitemap {
  const posts = getAllPosts().map((post) => ({
    url: `${SITE}/blog/${post.slug}`,
    lastModified: new Date(lastChange(post)),
    changeFrequency: 'monthly' as const,
    priority: 0.7,
  }))

  return [
    { url: SITE, changeFrequency: 'weekly', priority: 1 },
    { url: `${SITE}/mcp`, changeFrequency: 'weekly', priority: 0.9 },
    { url: `${SITE}/docs/api`, changeFrequency: 'monthly', priority: 0.9 },
    { url: `${SITE}/blog`, lastModified: posts.map((p) => p.lastModified).sort((a, b) => +b - +a)[0], changeFrequency: 'weekly', priority: 0.8 },
    { url: `${SITE}/privacidade`, changeFrequency: 'monthly', priority: 0.4 },
    ...posts,
  ]
}
