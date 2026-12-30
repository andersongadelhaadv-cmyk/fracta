import type { Metadata } from 'next'

const IMAGE = '/brand/og.png'

/**
 * Open Graph e Twitter de uma página. O Next troca o objeto do layout inteiro, sem mesclar:
 * página que define só o título perde imagem, e sem `twitter` próprio herda o da home.
 */
export function social({ title, description, url }: { title: string; description: string; url: string }): Pick<Metadata, 'openGraph' | 'twitter'> {
  return {
    openGraph: {
      type: 'website', locale: 'pt_BR', siteName: 'Fracta', title, description, url,
      images: [{ url: IMAGE, width: 1200, height: 630, alt: 'Fracta' }],
    },
    twitter: { card: 'summary_large_image', title, description, images: [IMAGE] },
  }
}
