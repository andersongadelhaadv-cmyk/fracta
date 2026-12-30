import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { getStore } from '@/lib/scan-store'
import { ReportView } from '@/components/ReportView'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'

export const runtime = 'nodejs'
export const dynamic = 'force-dynamic'

function getResult(shareId: string) {
  const store = getStore()
  return store?.getByShareId(shareId) ?? null
}

export async function generateMetadata({ params }: { params: Promise<{ shareId: string }> }): Promise<Metadata> {
  const { shareId } = await params
  const result = getResult(shareId)
  if (!result) return { title: 'Relatório não encontrado' }
  let host = result.url
  try { host = new URL(result.url).host } catch { /* mantém */ }
  const grade = result.grade ? `Nota ${result.grade}` : 'Inconclusivo'
  const title = `${grade} · ${host}`
  return {
    title,
    // Quem tem o link lê; buscador não lista falhas de site de terceiro.
    robots: { index: false, follow: false },
    description: `Relatório passivo de segurança e LGPD de ${host} pelo Fracta.`,
    openGraph: {
      title: `${title} · Fracta`,
      description: `Headers, TLS, cookies e LGPD-lite de ${host}.`,
      // imagem OG = card dinâmico 1200×630 (opengraph-image.tsx, convenção do Next).
    },
  }
}

export default async function ResultPage({ params }: { params: Promise<{ shareId: string }> }) {
  const { shareId } = await params
  const result = getResult(shareId)
  if (!result) notFound()

  // Medição agregada (1x por render de página; generateMetadata não conta):
  // um relatório compartilhado foi aberto — sinal de alcance viral. Sem PII.
  getStore()?.bump('report_view')

  return (
    <main className="min-h-screen">
      <Header />
      <div className="mx-auto max-w-content px-5 pb-16">
        <p className="mb-3 text-right">
          <Link href="/" className="font-mono text-xs text-accent hover:underline">nova análise →</Link>
        </p>
        <ReportView result={result} shareId={shareId} />
      </div>
      <Footer />
    </main>
  )
}
