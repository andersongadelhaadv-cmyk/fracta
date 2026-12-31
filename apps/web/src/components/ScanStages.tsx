import { STAGES, type StageMap, type StageState } from '@/lib/scan-stream'

/** "Feito" usa a cor da marca, e não verde: a etapa terminou, mas pode ter achado problema. */
const STATE: Record<StageState | 'waiting', { text: string; tone: string }> = {
  waiting: { text: 'na fila', tone: 'text-faint' },
  running: { text: 'em andamento', tone: 'text-text' },
  done: { text: 'feito', tone: 'text-accent' },
  partial: { text: 'feito em parte', tone: 'text-muted' },
  skipped: { text: 'não verificado', tone: 'text-muted' },
}

function Icon({ state }: { state: StageState | 'waiting' }) {
  const ring = { cx: 8, cy: 8, r: 6.25, fill: 'none', strokeWidth: 1.5 }
  return (
    <svg width="16" height="16" viewBox="0 0 16 16" aria-hidden className={`shrink-0 ${state === 'running' ? 'motion-safe:animate-spin' : ''}`}>
      {state === 'running' && (
        <>
          <circle {...ring} stroke="var(--border-strong)" />
          <circle {...ring} stroke="var(--accent)" strokeDasharray="13 40" strokeLinecap="round" />
        </>
      )}
      {state === 'done' && <path d="M3 8.5l3.2 3.2L13 5" fill="none" stroke="var(--accent)" strokeWidth="1.75" strokeLinecap="round" strokeLinejoin="round" />}
      {state === 'partial' && (
        <>
          <circle {...ring} stroke="var(--muted)" />
          <path d="M8 1.75a6.25 6.25 0 0 1 0 12.5z" fill="var(--muted)" />
        </>
      )}
      {state === 'skipped' && <circle {...ring} stroke="var(--muted)" strokeDasharray="2.5 2.4" />}
      {state === 'waiting' && <circle cx="8" cy="8" r="2" fill="var(--border-strong)" />}
    </svg>
  )
}

/** Etapas da análise, só com o que o servidor já avisou. Sem porcentagem: ninguém sabe quanto falta. */
export function ScanStages({ stages }: { stages: StageMap }) {
  return (
    <div className="absolute inset-x-0 top-0 z-10 mt-2 rounded-md border border-border-strong bg-surface px-4 py-2.5 shadow-[0_16px_40px_rgb(0_0_0/0.55)]">
      <ul aria-label="Etapas da análise" className="grid gap-x-4 sm:grid-flow-col sm:grid-cols-[1.2fr_1fr] sm:grid-rows-3">
        {STAGES.map(({ id, label, short }) => {
          const state = stages[id] ?? 'waiting'
          return (
            <li key={id} className="flex h-8 items-center sm:h-7 gap-2 whitespace-nowrap text-sm">
              <Icon state={state} />
              <span className={state === 'waiting' ? 'text-faint' : 'text-text'}>
                <span className={short && 'sm:hidden'}>{label}</span>
                {short && <span className="hidden sm:inline">{short}</span>}
              </span>
              {/* `key`: o texto novo entra no lugar do antigo, em vez de contar como texto que se moveu. */}
              <span key={state} className={`ml-auto text-[13px] ${STATE[state].tone}`}>{STATE[state].text}</span>
            </li>
          )
        })}
      </ul>
    </div>
  )
}
