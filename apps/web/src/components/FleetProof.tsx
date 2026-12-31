import Link from 'next/link'
import type { ScanGrade } from '@fracta/web-scan'
import { gradeColor } from '@/lib/grade-ui'
import { chipStyle } from '@/lib/severity'
import type { FleetEntry } from '@/lib/fleet'

function GradeChip({ grade }: { grade: ScanGrade }) {
  return (
    <span
      className="flex h-10 w-10 shrink-0 items-center justify-center rounded font-mono text-lg font-semibold"
      style={chipStyle(gradeColor(grade))}
    >
      {grade}
    </span>
  )
}

/**
 * Notas da própria casa, apresentadas como tal: o scan mais recente de cada site da PreviusIA,
 * com link para o relatório real. Lida do store a cada render: nota fixa no código envelhece e
 * o link quebra quando o relatório expira. Sem nenhuma nota vigente, não há seção.
 */
export function FleetProof({ fleet }: { fleet: FleetEntry[] }) {
  if (fleet.length === 0) return null
  return (
    <section className="border-b border-border">
      <div className="mx-auto max-w-content px-5 py-16">
        <p className="font-mono text-xs uppercase tracking-wide text-accent">notas da casa</p>
        <h2 className="mt-3 max-w-2xl text-balance text-2xl font-semibold tracking-tight text-text sm:text-3xl">
          Começamos pelos nossos próprios sites.
        </h2>
        <p className="mt-3 max-w-2xl text-[15px] leading-relaxed text-muted">
          Os sites abaixo são todos da <span className="text-text">PreviusIA</span>, a empresa que faz o Fracta: não são
          clientes nem avaliação independente. As notas saem deste mesmo scanner. Abra e confira o relatório.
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
                <span className="block font-medium text-text">{s.name}</span>
                <span className="block truncate font-mono text-[13px] text-muted">{s.domain}</span>
              </span>
              <span className="shrink-0 text-[13px] text-muted transition-colors group-hover:text-accent">ver relatório →</span>
            </Link>
          ))}
        </div>

        <p className="mt-6 text-sm text-faint">
          Cada nota é a da análise mais recente. Site sem análise nos últimos 90 dias fica fora da lista.
        </p>
      </div>
    </section>
  )
}
