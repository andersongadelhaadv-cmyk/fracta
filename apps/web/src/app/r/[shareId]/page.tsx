import type { Metadata } from 'next'
import Link from 'next/link'
import { notFound } from 'next/navigation'
import { withFixPlan } from '@/lib/fix-plan'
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
  const card = { title: `${title} · Fracta`, description: `Relatório de segurança e LGPD de ${host}.` }
  return {
    title,
    // Quem tem o link lê; buscador não lista falhas de site de terceiro.
    robots: { index: false, follow: false },
    description: `Relatório de segurança e LGPD de ${host} pelo Fracta.`,
    // A imagem dos dois é o card 1200×630 com nota e domínio (opengraph-image.tsx). Sem `twitter`
    // próprio, o link compartilhado herdaria o card da home.
    openGraph: { type: 'website', locale: 'pt_BR', siteName: 'Fracta', ...card },
    twitter: { card: 'summary_large_image', ...card },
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
    <>
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      <div className="mx-auto max-w-content px-5 pb-16">
        <p className="mb-3 text-right">
          <Link href="/" className="inline-block py-1 [@media(pointer:coarse)]:py-3 text-sm text-accent hover:underline">Nova análise →</Link>
        </p>
        <ReportView result={result} shareId={shareId} summary={withFixPlan(result)} />
      </div>
      </main>
      <Footer />
    </>
  )
}
