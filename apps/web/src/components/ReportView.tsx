import type { PassiveScanResult } from '@fracta/web-scan'
import { GradeRing } from './GradeRing'
import { FindingRow } from './FindingRow'
import { Honesty } from './Honesty'
import { MonitorOptIn } from './MonitorOptIn'
import { BadgeEmbed } from './BadgeEmbed'
import { ZapApiSupporter } from './ZapApiSupporter'
import { EditorCta } from './EditorCta'
import { CopyButton } from './CopyButton'
import { toApiReport } from '@/lib/api-v1'
import { REMOVAL_DAYS, removalMailto } from '@/lib/contact'
import { sevColor, sevLabel, sortBySeverity, severityCounts } from '@/lib/grade-ui'

function host(url: string): string {
  try { return new URL(url).host } catch { return url }
}

/** Render completo de um resultado de scan. Componente puro (SSR ou inline). */
export function ReportView({ result, shareId }: { result: PassiveScanResult; shareId?: string }) {
  const findings = sortBySeverity(result.findings)
  const counts = severityCounts(result.findings)
  const date = new Date(result.scannedAt).toLocaleString('pt-BR', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'America/Sao_Paulo' })

  return (
    <article className="mx-auto w-full max-w-content">
      <header className="flex flex-col gap-6 rounded-md border border-border bg-surface p-6 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0">
          <p className="font-mono text-xs uppercase tracking-wide text-faint">relatório passivo</p>
          <h1 className="mt-1 truncate font-mono text-lg text-text">{host(result.url)}</h1>
          <p className="mt-1 text-xs text-muted">analisado em {date} (horário de Brasília)</p>
          {shareId && (
            <p className="mt-2 flex flex-wrap items-center gap-x-2 gap-y-1 text-xs text-muted">
              <a href={`/api/v1/reports/${shareId}`} className="text-accent hover:underline">ver em JSON</a>
              <CopyButton
                text={JSON.stringify(toApiReport(result, shareId), null, 2)}
                label="copiar JSON"
                failHint="abra “ver em JSON”"
              />
              <a href="/docs/api" className="text-accent hover:underline">usar a API</a>
            </p>
          )}
          {result.finalUrl && <p className="mt-1 break-all text-xs text-muted">O site redirecionou: a nota é de <span className="font-mono text-text">{result.finalUrl}</span></p>}
          <div className="mt-3 flex flex-wrap gap-2">
            {counts.length === 0 && result.verdict === 'ok' && (
              <span className="rounded px-2 py-1 font-mono text-xs text-[var(--grade-a)]" style={{ border: '1px solid var(--grade-a)33' }}>
                nenhum achado nos checks executados
              </span>
            )}
            {counts.map(({ sev, n }) => (
              <span
                key={sev}
                className="rounded px-2 py-1 font-mono text-xs"
                style={{ color: sevColor(sev), border: `1px solid ${sevColor(sev)}33`, background: `${sevColor(sev)}10` }}
              >
                {n} {sevLabel(sev)}
              </span>
            ))}
          </div>
        </div>
        <div className="shrink-0 self-center">
          <GradeRing grade={result.grade} score={result.score} />
        </div>
      </header>

      <section className="mt-4">
        <Honesty result={result} />
      </section>

      {findings.length > 0 && (
        <section className="mt-4 rounded-md border border-border bg-surface p-6">
          <h2 className="font-mono text-xs uppercase tracking-wide text-muted">achados ({findings.length})</h2>
          <ul className="mt-2">
            {findings.map((f) => (
              <FindingRow key={f.id} finding={f} />
            ))}
          </ul>
        </section>
      )}

      <section className="mt-4">
        <EditorCta hasFindings={findings.length > 0} />
      </section>

      {shareId && result.grade && (
        <section className="mt-4">
          <BadgeEmbed shareId={shareId} grade={result.grade} />
        </section>
      )}

      <section className="mt-4">
        <MonitorOptIn url={result.url} />
      </section>

      <section className="mt-4">
        <ZapApiSupporter />
      </section>

      {shareId && (
        <p className="mt-6 text-sm text-muted">
          É o dono deste site?{' '}
          <a href={removalMailto(shareId)} className="text-accent underline hover:no-underline">Peça a remoção do relatório</a>.
          {' '}Tiramos do ar em até {REMOVAL_DAYS} dias.
        </p>
      )}
    </article>
  )
}
