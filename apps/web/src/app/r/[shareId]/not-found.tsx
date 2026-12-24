import Link from 'next/link'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'

export default function ReportNotFound() {
  return (
    <main className="min-h-screen">
      <Header />
      <section className="mx-auto max-w-content px-5 py-24">
        <h1 className="text-3xl font-semibold tracking-tight text-text">Relatório não encontrado</h1>
        <p className="mt-3 max-w-xl text-muted">
          Relatórios são apagados cerca de 90 dias depois da análise. Rode uma nova: leva poucos segundos.
        </p>
        <Link href="/" className="mt-6 inline-block font-mono text-sm text-accent hover:underline">nova análise →</Link>
      </section>
      <Footer />
    </main>
  )
}
