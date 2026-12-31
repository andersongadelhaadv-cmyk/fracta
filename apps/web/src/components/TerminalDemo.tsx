import { Tokens } from './Tokens'
import { CLI_DEMO, CLI_DEMO_COMMAND } from '@/lib/sample-report'

const COLOR: Record<string, string> = {
  ALTO: 'var(--sev-high)', MÉDIO: 'var(--sev-medium)', BAIXO: 'var(--sev-low)', INFO: 'var(--sev-info)',
}

/**
 * Trecho REAL da saída do CLI (`lib/sample-report.ts`; o teste confere contra o formatador do
 * CLI). Texto em HTML, e não imagem: quebra linha no celular e pode ser selecionado.
 */
export function TerminalDemo() {
  return (
    <figure className="max-w-2xl">
      <div className="overflow-hidden rounded-md border border-border-strong bg-surface">
        <div className="flex items-center gap-1.5 border-b border-border px-4 py-3" aria-hidden>
          {[0, 1, 2].map((i) => <span key={i} className="h-2.5 w-2.5 rounded-full bg-border-strong" />)}
        </div>
        <div className="space-y-2 p-4 font-mono text-[13px] leading-relaxed sm:p-5 sm:text-sm">
          <p className="break-words text-text"><span className="text-accent" aria-hidden>$ </span><Tokens text={CLI_DEMO_COMMAND} /></p>
          <p className="pt-1 text-muted">{CLI_DEMO.header}</p>
          <p className="font-semibold text-text">{CLI_DEMO.grade}</p>
          <ul className="space-y-1.5 pt-1">
            {CLI_DEMO.findings.map(([level, title]) => (
              <li key={title} className="grid grid-cols-[4rem_minmax(0,1fr)] gap-x-2 sm:grid-cols-[5rem_minmax(0,1fr)]">
                <span style={{ color: COLOR[level] }}>{level}</span>
                <span className="break-words text-text"><Tokens text={title} /></span>
              </li>
            ))}
          </ul>
        </div>
      </div>
      <figcaption className="mt-3 text-[13px] leading-relaxed text-muted">
        Saída do CLI 0.5.0 para example.com, um site público de demonstração, com a análise feita em 30/12/2026. Resumida: o
        comando também mostra a correção de cada item. O resultado muda conforme o site e a versão.
      </figcaption>
    </figure>
  )
}
