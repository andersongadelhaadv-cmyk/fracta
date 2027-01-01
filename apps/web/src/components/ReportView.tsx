import Link from 'next/link'
import type { Finding } from '@fracta/core'
import type { PassiveScanResult } from '@fracta/web-scan'
import { GradeRing } from './GradeRing'
import { FindingRow } from './FindingRow'
import { Honesty } from './Honesty'
import { MonitorOptIn } from './MonitorOptIn'
import { BadgeEmbed } from './BadgeEmbed'
import { EditorCta } from './EditorCta'
import { CopyButton } from './CopyButton'
import { ShareReport } from './ShareReport'
import { SummaryPanel } from './SummaryPanel'
import { summarize, type ReportSummary } from '@/lib/report-summary'
import { shareMessage } from '@/lib/share-message'
import { SITE_URL } from '@/lib/config'
import { toApiReport } from '@/lib/api-v1'
import { REMOVAL_DAYS, removalMailto } from '@/lib/contact'
import { sevColor, sortBySeverity, severityCounts } from '@/lib/grade-ui'
import { chipStyle, countLabel, splitFindings } from '@/lib/severity'

function host(url: string): string {
  try { return new URL(url).host } catch { return url }
}

function Findings({ title, note, findings }: { title: string; note: string; findings: Finding[] }) {
  return (
    <section className="mt-4 rounded-md border border-border bg-surface p-5 sm:p-7">
      <h2 className="text-xl font-semibold tracking-tight text-text">
        {title} <span className="font-mono text-base font-normal text-faint">({findings.length})</span>
      </h2>
      <p className="mt-1 text-sm text-muted">{note}</p>
      <ul className="mt-1">
        {findings.map((f) => (
          <FindingRow key={f.id} finding={f} />
        ))}
      </ul>
    </section>
  )
}

/**
 * Render completo de um resultado de scan. Componente puro (SSR ou inline). `summary` com o ganho
 * na nota vem pronto do servidor (`withFixPlan`); sem ele, o resumo sai sem simulação.
 */
export function ReportView({ result, shareId, summary = summarize(result) }: { result: PassiveScanResult; shareId?: string; summary?: ReportSummary }) {
  const { toFix, toKnow } = splitFindings(sortBySeverity(result.findings))
  const counts = severityCounts(result.findings)
  const date = new Date(result.scannedAt).toLocaleString('pt-BR', { dateStyle: 'medium', timeStyle: 'short', timeZone: 'America/Sao_Paulo' })

  return (
    <article className="mx-auto w-full max-w-content">
      <header className="rounded-md border border-border bg-surface p-5 sm:p-7">
        <div className="flex flex-col gap-6 sm:flex-row sm:items-center sm:justify-between">
          <div className="min-w-0">
            <p className="font-mono text-xs uppercase tracking-wide text-faint">relatório de segurança e LGPD</p>
            <h1 className="mt-2 break-words font-mono text-xl text-text sm:text-2xl">{host(result.url)}</h1>
            <p className="mt-1 text-sm text-muted">Analisado em {date} (horário de Brasília)</p>
            {result.finalUrl && <p className="mt-1 break-words text-sm text-muted">O site redirecionou: a nota é de <span className="font-mono text-text">{result.finalUrl}</span></p>}
            <div className="mt-4 flex flex-wrap gap-2">
              {counts.length === 0 && result.verdict === 'ok' && (
                <span className="rounded px-2 py-1 font-mono text-[13px]" style={chipStyle('var(--grade-a)')}>
                  nenhum achado no que foi verificado
                </span>
              )}
              {counts.map(({ sev, n }) => (
                <span key={sev} className="rounded px-2 py-1 font-mono text-[13px]" style={chipStyle(sevColor(sev))}>
                  {countLabel(sev, n)}
                </span>
              ))}
            </div>
          </div>
          <div className="shrink-0 self-center">
            <GradeRing grade={result.grade} score={result.score} />
          </div>
        </div>
        {shareId && (
          <ShareReport
            url={`${SITE_URL}/r/${shareId}`}
            title={`Relatório de segurança de ${host(result.url)}`}
            message={shareMessage(host(result.url), result, summary, `${SITE_URL}/r/${shareId}`)}
          />
        )}
        {shareId && (
          <p className="mt-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-sm text-muted">
            <a href={`/api/v1/reports/${shareId}`} className="py-1 text-accent hover:underline">Ver em JSON</a>
            <CopyButton
              text={JSON.stringify(toApiReport(result, shareId), null, 2)}
              label="copiar JSON"
              failHint="abra “Ver em JSON”"
            />
            <Link href="/docs/api" className="py-1 text-accent hover:underline">Usar a API</Link>
          </p>
        )}
      </header>

      <SummaryPanel summary={summary} now={result} />

      <section className="mt-4">
        <Honesty result={result} />
      </section>

      {toFix.length > 0 && <Findings title="O que corrigir" note="Do mais grave ao mais leve." findings={toFix} />}
      {toKnow.length > 0 && <Findings title="Bom saber" note="Informações que não tiram pontos da nota." findings={toKnow} />}

      <section className="mt-4">
        <EditorCta hasFindings={toFix.length > 0} />
      </section>

      {shareId && result.grade && (
        <section className="mt-4">
          <BadgeEmbed shareId={shareId} grade={result.grade} />
        </section>
      )}

      <section className="mt-4">
        <MonitorOptIn url={result.url} />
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
