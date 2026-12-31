import Link from 'next/link'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'

export const metadata = { title: 'Página não encontrada' }

export default function NotFound() {
  return (
    <>
      <Header />
      <main id="conteudo" tabIndex={-1} className="min-h-[60vh]">
      <section className="mx-auto max-w-content px-5 py-24">
        <p className="font-mono text-xs uppercase tracking-wide text-accent">404</p>
        <h1 className="mt-4 text-3xl font-semibold tracking-tight text-text">Página não encontrada</h1>
        <p className="mt-3 max-w-xl text-muted">O endereço não existe ou foi movido.</p>
        <Link href="/" className="mt-6 inline-block py-1 text-[15px] text-accent hover:underline">Analisar um site →</Link>
      </section>
      </main>
      <Footer />
    </>
  )
}
