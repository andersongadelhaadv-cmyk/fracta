import Link from 'next/link'
import type { ScanGrade } from '@fracta/web-scan'
import { gradeColor } from '@/lib/grade-ui'
import { getStore } from '@/lib/scan-store'

/**
 * Prova social HONESTA: a nota do scan mais recente de cada SaaS da PreviusIA, com link
 * para o relatório real. Lida do store a cada render: nota fixa no código envelhece e o
 * link quebra quando o relatório expira. Sem scan vigente, não há nota a mostrar.
 */
const FLEET = [
  { name: 'ADVOCUS', domain: 'advocus.com.br' },
  { name: 'Veredicto', domain: 'veredicto.tech' },
  { name: 'DoutorINSS', domain: 'doutorinss.com' },
  { name: 'VeriJus', domain: 'verijus.com.br' },
  { name: 'Pleita', domain: 'pleita.pro' },
  { name: 'PreviusIA', domain: 'previusia.com.br' },
]

function GradeChip({ grade }: { grade: ScanGrade | null }) {
  const c = gradeColor(grade)
  return (
    <span
      className="flex h-9 w-9 shrink-0 items-center justify-center rounded font-mono text-lg font-semibold"
      style={{ color: c, border: `1px solid ${c}55`, background: `${c}12` }}
    >
      {grade ?? '—'}
    </span>
  )
}

export function FleetProof() {
  const store = getStore()
  const fleet = FLEET.map((s) => {
    const latest = store?.getLatestConclusive(`https://${s.domain}/`)
    return { ...s, grade: latest?.result.grade ?? null, href: latest ? `/r/${latest.shareId}` : `/?url=${s.domain}` }
  })
  return (
    <section className="border-b border-border">
      <div className="mx-auto max-w-content px-5 py-14">
        <p className="font-mono text-xs uppercase tracking-wide text-accent">a prova</p>
        <h2 className="mt-3 max-w-2xl text-2xl font-semibold tracking-tight text-text sm:text-3xl">
          Não confie na nossa palavra.<br className="hidden sm:block" /> Veja as notas que demos à nossa própria frota.
        </h2>
        <p className="mt-3 max-w-2xl text-sm leading-relaxed text-muted">
          Antes de avaliar o seu, o Fracta audita os SaaS que a PreviusIA opera. Estas são notas <span className="text-text">reais</span>,
          geradas por este mesmo scanner — clique e veja o relatório completo ou rode a análise agora. Depois, rode no seu site.
        </p>

        <div className="mt-8 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
          {fleet.map((s) => (
            <Link
              key={s.domain}
              href={s.href}
              className="group flex items-center gap-4 rounded-md border border-border bg-surface px-4 py-4 transition-colors hover:border-border-strong"
            >
              <GradeChip grade={s.grade} />
              <span className="min-w-0 flex-1">
                <span className="block font-mono text-sm font-medium text-text">{s.name}</span>
                <span className="block truncate font-mono text-xs text-faint">{s.domain}</span>
              </span>
              <span className="font-mono text-xs text-faint transition-colors group-hover:text-accent">{s.grade ? 'ver →' : 'analisar →'}</span>
            </Link>
          ))}
        </div>

        <p className="mt-6 font-mono text-xs text-faint">
          Cada nota é a da análise mais recente. Sem análise nos últimos 90 dias, não mostramos nota.
        </p>
      </div>
    </section>
  )
}
