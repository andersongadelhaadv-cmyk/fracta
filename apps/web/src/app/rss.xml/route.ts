import { getAllPosts } from '@/lib/blog'
import { buildRss } from '@/lib/blog-feed'

// Gerado no build: os artigos são arquivos do repositório.
export const dynamic = 'force-static'

export function GET() {
  return new Response(buildRss(getAllPosts(), 'https://fracta.pro'), {
    headers: { 'content-type': 'application/rss+xml; charset=utf-8' },
  })
}
