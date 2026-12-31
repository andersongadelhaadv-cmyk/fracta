import Link from 'next/link'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'

export default function ReportNotFound() {
  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      <section className="mx-auto max-w-content px-5 py-24">
        <h1 className="text-3xl font-semibold tracking-tight text-text">Relatório não encontrado</h1>
        <p className="mt-3 max-w-xl text-muted">
          Relatórios são apagados cerca de 90 dias depois da análise. Rode uma nova: leva poucos segundos.
        </p>
        <Link href="/" className="mt-6 inline-block py-1 text-[15px] text-accent hover:underline">Nova análise →</Link>
      </section>
      </main>
      <Footer />
    </>
  )
}
