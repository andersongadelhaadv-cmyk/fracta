import type { ScanGrade } from '@fracta/web-scan'
import type { FixPlan, ReportSummary } from '@/lib/report-summary'
import { gradeColor, sevColor, sevLabel } from '@/lib/grade-ui'
import { findingAnchor } from '@/lib/severity'

const NUMBER = ['', 'uma', 'duas', 'três']
const points = (n: number) => `${n} ${n === 1 ? 'ponto' : 'pontos'}`

function planTitle({ kind, fixes, pending }: FixPlan): string {
  const n = fixes.length
  // Sem nota, a página não foi lida: não dá para dizer que são as únicas.
  if (kind === 'severity') return n === 1 ? 'Comece por esta correção' : `Comece por estas ${NUMBER[n]} correções`
  if (n === pending) return n === 1 ? 'A única correção pendente' : `As ${NUMBER[n]} correções pendentes`
  if (kind === 'best') return n === 1 ? 'A correção que mais sobe a nota' : `As ${NUMBER[n]} correções que mais sobem a nota`
  return `Comece por estas ${NUMBER[n]} correções`
}

function planNote({ kind, fixes, pending }: FixPlan, score: number | null): string | null {
  if (kind === 'old-rules') return 'Este relatório é de uma versão anterior das regras, por isso não calculamos o ganho na nota. Faça uma nova análise para ver.'
  if (kind === 'floor') return `São as mais graves. A nota continua em ${score} só com elas, porque há outros achados que também pesam.`
  if (kind === 'severity') return pending > fixes.length ? 'São as mais graves entre as encontradas.' : null
  const all = fixes.length === 1 ? 'a correção feita' : `as ${NUMBER[fixes.length]} feitas`
  const together = fixes.length > 1 && fixes.some((f) => f.gain === undefined) ? ' Os pontos valem para o conjunto: uma a uma, a nota pode subir menos.' : ''
  const shuffled = fixes.some((f, i) => i > 0 && (f.gain ?? 0) > (fixes[i - 1].gain ?? 0))
  const order = shuffled ? 'A lista segue a gravidade, não os pontos. ' : ''
  return `${order}Conta feita com as regras da própria nota, com ${all} por completo e o resto do site igual.${together}`
}

function Mark({ when, grade, score }: { when: string; grade: ScanGrade; score: number }) {
  return (
    <div>
      <dt className="text-[13px] text-muted">{when}</dt>
      <dd className="mt-1 flex items-baseline gap-2 font-mono">
        <span className="text-4xl font-semibold leading-none" style={{ color: gradeColor(grade) }}>{grade}</span>
        <span className="text-[15px] text-text">{score}<span className="text-faint">/100</span></span>
      </dd>
    </div>
  )
}

/** Onde começa cada letra, na mesma escala do grader. */
export const LETTERS: ReadonlyArray<readonly [ScanGrade, number]> = [['F', 0], ['E', 20], ['D', 40], ['C', 60], ['B', 75], ['A', 90]]

function Projection({ now, after, note }: { now: { grade: ScanGrade; score: number }; after: NonNullable<FixPlan['after']>; note: string | null }) {
  return (
    <div className="grow basis-80 bg-bg p-5 shadow-[-1px_-1px_0_var(--border)] sm:p-7">
      <dl className="flex items-end gap-5">
        <Mark when="Nota hoje" grade={now.grade} score={now.score} />
        <span aria-hidden className="pb-0.5 text-xl text-faint">→</span>
        <Mark when="Depois" grade={after.grade} score={after.score} />
      </dl>
      <div aria-hidden className="mt-5">
        <div className="relative h-2 overflow-hidden rounded-full bg-border-strong">
          <span className="absolute inset-y-0 left-0 opacity-45" style={{ width: `${after.score}%`, background: gradeColor(after.grade) }} />
          <span className="absolute inset-y-0 left-0" style={{ width: `${now.score}%`, background: gradeColor(now.grade) }} />
        </div>
        <div className="relative mt-1.5 h-4 font-mono text-[13px] text-faint">
          {LETTERS.map(([letter, from]) => (
            <span key={letter} className="absolute" style={{ left: `${from}%`, color: letter === after.grade ? gradeColor(letter) : undefined }}>{letter}</span>
          ))}
        </div>
      </div>
      <p className="mt-4 text-[15px] font-medium text-text">Ganho de {points(after.gain)}</p>
      <p className="mt-1.5 text-[13px] leading-relaxed text-muted">{note}</p>
    </div>
  )
}

/** O relatório em uma tela: o risco principal e por onde começar. Tudo calculado antes, aqui só desenha. */
export function SummaryPanel({ summary, now }: { summary: ReportSummary; now: { grade: ScanGrade | null; score: number | null } }) {
  const { label, headline, note, plan } = summary
  const projected = plan?.after && now.grade && now.score !== null ? { now: { grade: now.grade, score: now.score }, after: plan.after } : null
  const basis = plan && planNote(plan, now.score)
  return (
    <section aria-labelledby="resumo" className="mt-4 overflow-hidden rounded-md border border-border bg-surface">
      <div className="p-5 sm:p-7">
        <p className="text-sm font-medium text-accent">{label}</p>
        <h2 id="resumo" className="mt-2 max-w-3xl text-balance text-xl font-semibold leading-snug tracking-tight text-text sm:text-2xl sm:leading-snug">{headline}</h2>
        {note && <p className="mt-2 max-w-3xl text-[15px] leading-relaxed text-muted">{note}</p>}
      </div>
      {plan && (
        // Quebra pela largura do bloco, e não da tela: na home o relatório pode abrir numa coluna estreita.
        <div className="flex flex-wrap border-t border-border">
          <div className="min-w-0 grow-[999] basis-[26rem] p-5 sm:p-7">
            <h3 className="text-balance text-[17px] font-medium text-text">{planTitle(plan)}</h3>
            <ol className="mt-2 divide-y divide-border">
              {plan.fixes.map((f, i) => (
                <li key={f.id}>
                  {/* Âncora comum: funciona sem JavaScript, e o navegador leva o foco junto. */}
                  <a href={`#${encodeURIComponent(findingAnchor(f.id))}`} className="group flex items-start gap-3.5 py-3">
                    <span aria-hidden className="w-3 shrink-0 font-mono text-[15px] leading-6 text-faint">{i + 1}</span>
                    <span className="min-w-0 flex-1">
                      <span className="block text-[15px] leading-6 text-text underline-offset-4 group-hover:underline">{f.title}</span>
                      <span className="mt-0.5 block text-[13px]" style={{ color: sevColor(f.severity) }}>
                        {sevLabel(f.severity)}<span className="text-muted"> · ver como corrigir</span>
                      </span>
                    </span>
                    {f.gain !== undefined && (
                      <span className="shrink-0 whitespace-nowrap font-mono text-[15px] leading-6 text-text">
                        +{f.gain}<span className="sr-only"> {f.gain === 1 ? 'ponto' : 'pontos'}</span>
                      </span>
                    )}
                  </a>
                </li>
              ))}
            </ol>
            {!projected && basis && <p className="mt-3 max-w-2xl text-[13px] leading-relaxed text-muted">{basis}</p>}
          </div>
          {projected && <Projection {...projected} note={basis} />}
        </div>
      )}
    </section>
  )
}
