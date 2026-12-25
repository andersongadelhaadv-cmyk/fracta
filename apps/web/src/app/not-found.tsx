import Link from 'next/link'
import { Header } from '@/components/Header'
import { Footer } from '@/components/Footer'

export const metadata = { title: 'Página não encontrada' }

export default function NotFound() {
  return (
    <main className="min-h-screen">
      <Header />
      <section className="mx-auto max-w-content px-5 py-24">
        <p className="font-mono text-xs uppercase tracking-wide text-accent">404</p>
        <h1 className="mt-4 text-3xl font-semibold tracking-tight text-text">Página não encontrada</h1>
        <p className="mt-3 max-w-xl text-muted">O endereço não existe ou foi movido.</p>
        <Link href="/" className="mt-6 inline-block font-mono text-sm text-accent hover:underline">analisar um site →</Link>
      </section>
      <Footer />
    </main>
  )
}
