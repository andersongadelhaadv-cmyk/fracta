import { GradeRing } from './GradeRing'
import { sevLabel } from '@/lib/grade-ui'
import { SAMPLE_GRADE, SAMPLE_ROWS } from '@/lib/sample-report'

/**
 * Amostra estática de relatório para o herói — o produto é a demonstração.
 * Inclui de propósito uma linha "não verificado" para mostrar a honestidade.
 */
const icon = { ok: '✓', fail: '✗', na: '○' }
const iconColor = { ok: 'var(--grade-a)', fail: 'var(--sev-high)', na: 'var(--faint)' }

export function SampleReport() {
  return (
    <div className="rounded-md border border-border bg-surface p-5">
      <div className="flex items-center justify-between">
        <div>
          <p className="font-mono text-xs uppercase tracking-wide text-faint">exemplo de relatório</p>
          <p className="mt-1 font-mono text-sm text-text">www.exemplo.com.br</p>
        </div>
        <GradeRing grade={SAMPLE_GRADE.grade} score={SAMPLE_GRADE.score} size={92} />
      </div>
      <ul className="mt-3 divide-y divide-border">
        {SAMPLE_ROWS.map((r) => (
          <li key={r.label} className="flex items-center justify-between gap-3 py-2.5">
            <span className="flex min-w-0 items-center gap-2.5">
              <span className="font-mono text-sm" style={{ color: iconColor[r.state] }} aria-hidden>{icon[r.state]}</span>
              <span className="text-sm text-text">{r.label}</span>
            </span>
            <span className="shrink-0 text-[13px] text-muted">
              {r.note}{r.severity && ` · ${sevLabel(r.severity).toLowerCase()}`}
            </span>
          </li>
        ))}
      </ul>
      <p className="mt-3 text-[13px] text-muted">
        O que não conseguimos verificar <span className="text-text">nunca conta como aprovado</span>.
      </p>
    </div>
  )
}
