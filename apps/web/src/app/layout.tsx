import type { Metadata, Viewport } from 'next'
import { Inter, JetBrains_Mono, Chakra_Petch } from 'next/font/google'
import { JsonLd } from '@/components/JsonLd'
import { CookieConsent } from '@/components/CookieConsent'
import './globals.css'

const sans = Inter({ subsets: ['latin'], variable: '--font-sans', display: 'swap' })
const mono = JetBrains_Mono({ subsets: ['latin'], variable: '--font-mono', display: 'swap' })
const display = Chakra_Petch({ subsets: ['latin'], weight: ['600', '700'], variable: '--font-display', display: 'swap' })

const SITE = 'https://fracta.pro'

// Render dinâmico: o CSP com nonce por-request (middleware) só é aplicado aos
// <script> inline do Next quando a página é renderizada a cada request. Estático
// baked no build → HTML sem nonce → hidratação bloqueada. Custo desprezível nesta
// escala; ganho = CSP nonce-based real (não 'unsafe-inline', que o próprio scanner reprova).
export const dynamic = 'force-dynamic'

export const metadata: Metadata = {
  metadataBase: new URL(SITE),
  title: {
    default: 'Fracta — scanner de segurança e LGPD para o seu site',
    template: '%s · Fracta',
  },
  description:
    'Digite o endereço do seu site e veja em segundos onde ele está desprotegido e como corrigir. Nota de A a F e sinais de LGPD. Grátis e sem cadastro.',
  keywords: ['segurança', 'headers', 'TLS', 'LGPD', 'scanner', 'SaaS', 'OWASP', 'cookies'],
  authors: [{ name: 'Anderson Gadelha' }],
  openGraph: {
    type: 'website',
    locale: 'pt_BR',
    url: SITE,
    siteName: 'Fracta',
    title: 'Fracta — scanner de segurança e LGPD para o seu site',
    description:
      'Veja em segundos onde o seu site está desprotegido e como corrigir. Nota de A a F e sinais de LGPD. Grátis e sem cadastro.',
    images: [{ url: '/brand/og.png', width: 1200, height: 630, alt: 'Fracta — scanner passivo de segurança e LGPD' }],
  },
  twitter: {
    card: 'summary_large_image',
    title: 'Fracta — scanner de segurança e LGPD',
    description: 'Veja em segundos onde o seu site está desprotegido e como corrigir. Grátis e sem cadastro.',
    images: ['/brand/og.png'],
  },
  // Prévia grande de imagem na busca; requisito para imagem grande no Google Discover.
  robots: { index: true, follow: true, 'max-image-preview': 'large' },
}

export const viewport: Viewport = {
  themeColor: '#0a0b0d',
  colorScheme: 'dark',
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="pt-BR" className={`${sans.variable} ${mono.variable} ${display.variable}`}>
      <body>
        <JsonLd />
        {children}
        <CookieConsent />
      </body>
    </html>
  )
}
