import type { ScanGrade } from '@fracta/web-scan'
import { badgeSnippets } from '@/lib/badge'
import { CopyButton } from './CopyButton'

/**
 * Loop de distribuição (#39): dá ao dono do site um badge "nota A · Fracta" com
 * LINK DE VOLTA p/ o relatório em fracta.pro. Preview + snippets copiáveis.
 */
export function BadgeEmbed({ shareId, grade }: { shareId: string; grade: ScanGrade }) {
  const { html, markdown } = badgeSnippets(shareId, grade)
  return (
    <div className="rounded-md border border-border bg-surface p-5 sm:p-7">
      <h2 className="text-xl font-semibold tracking-tight text-text">Mostre a nota no seu site</h2>
      <p className="mt-2 max-w-3xl text-[15px] leading-relaxed text-muted">
        O selo acompanha a análise mais recente deste endereço. O relatório e o selo expiram cerca de 90 dias
        depois desta análise.
      </p>
      {/* Caminho relativo: a CSP só aceita imagem do próprio site (www e ambiente local inclusos). */}
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src={`/api/badge/${shareId}`} alt={`Fracta — nota ${grade}`} width={150} height={40} className="mt-4" />
      {[
        { name: 'HTML', where: 'para o site', code: html },
        { name: 'Markdown', where: 'para o README', code: markdown },
      ].map(({ name, where, code }) => (
        <div key={name} className="mt-5">
          <div className="flex items-center justify-between gap-3">
            <p className="text-sm text-text">{name} <span className="text-muted">{where}</span></p>
            <CopyButton text={code} label={`copiar ${name}`} />
          </div>
          <pre tabIndex={0} className="mt-2 overflow-x-auto rounded border border-border bg-bg p-3 font-mono text-[13px] text-muted">
            <code>{code}</code>
          </pre>
        </div>
      ))}
    </div>
  )
}
