import type { ScanGrade } from '@fracta/web-scan'
import { badgeSnippets } from '@/lib/badge'
import { CopyButton } from './CopyButton'

/**
 * Loop de distribuição (#39): dá ao dono do site um badge "nota A · Fracta" com
 * LINK DE VOLTA p/ o relatório em fracta.pro. Cada badge embutido = um backlink
 * (SEO) e prova social (viral). Preview + snippets copiáveis — zero fricção.
 */
export function BadgeEmbed({ shareId, grade }: { shareId: string; grade: ScanGrade }) {
  const { html, markdown } = badgeSnippets(shareId, grade)
  return (
    <div className="rounded-md border border-border bg-surface p-6">
      <h2 className="font-mono text-xs uppercase tracking-wide text-muted">exiba seu badge</h2>
      <p className="mt-1 text-sm text-muted">
        Mostre a nota no seu site ou README. O badge acompanha a análise mais recente deste
        endereço. O relatório e o badge expiram cerca de 90 dias depois desta análise.
      </p>
      {/* Caminho relativo: a CSP só aceita imagem do próprio site (www e ambiente local inclusos). */}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={`/api/badge/${shareId}`} alt={`Fracta — nota ${grade}`} width={150} height={40} className="mt-4" />
      {[
        { name: 'HTML', where: 'para o site', code: html },
        { name: 'Markdown', where: 'para o README', code: markdown },
      ].map(({ name, where, code }) => (
        <div key={name} className="mt-4">
          <div className="flex items-center justify-between gap-3">
            <p className="font-mono text-xs text-muted">{name} <span className="text-faint">{where}</span></p>
            <CopyButton text={code} label={`copiar ${name}`} />
          </div>
          <pre className="mt-2 overflow-x-auto rounded border border-border bg-bg p-3 font-mono text-xs text-muted">
            <code>{code}</code>
          </pre>
        </div>
      ))}
    </div>
  )
}
