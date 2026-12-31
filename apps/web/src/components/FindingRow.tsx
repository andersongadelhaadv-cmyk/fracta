import type { Finding } from '@fracta/core'
import { Tokens } from './Tokens'
import { sevColor, sevLabel } from '@/lib/grade-ui'
import { parseInline, type Inline } from '@/lib/inline-md'
import { chipStyle, findingAnchor, fixFor, plainTitle } from '@/lib/severity'

const PRE = 'mt-2 whitespace-pre-wrap break-words rounded border border-border bg-bg px-3 py-2.5 font-mono text-[13px] leading-relaxed'

function InlineParts({ parts }: { parts: Inline[] }) {
  return parts.map((p, i) => {
    if (p.type === 'code') return <code key={i} className="break-words font-mono text-[0.9em] text-text">{p.text}</code>
    if (p.type === 'bold') return <strong key={i} className="font-semibold text-text"><InlineParts parts={p.children} /></strong>
    return <span key={i}>{p.text}</span>
  })
}

const Inline = ({ text }: { text: string }) => <InlineParts parts={parseInline(text)} />

/** Texto da correção: cerca de código (```) e linha que é só `código` viram bloco. */
function FixText({ text }: { text: string }) {
  const parts: Array<{ code: boolean; text: string }> = []
  const re = /```(?:[a-z]*)\n?([\s\S]*?)```|(?<=^|\n)`([^`\n]+)`(?=\n|$)/gi
  let last = 0
  for (const m of text.matchAll(re)) {
    if (m.index > last) parts.push({ code: false, text: text.slice(last, m.index) })
    parts.push({ code: true, text: (m[1] ?? m[2]).trim() })
    last = m.index + m[0].length
  }
  if (last < text.length) parts.push({ code: false, text: text.slice(last) })

  return parts.filter((p) => p.text.trim()).map((p, i) =>
    p.code
      ? <pre key={i} className={`${PRE} text-text`}>{p.text}</pre>
      : <p key={i} className={i > 0 ? 'mt-2' : ''}><Inline text={p.text.replace(/\s+/g, ' ')} /></p>,
  )
}

/**
 * Um achado. Todo conteúdo derivado do alvo (title/evidence) é renderizado como TEXTO:
 * o React escapa por padrão, então headers/cookies maliciosos do alvo não viram XSS.
 */
export function FindingRow({ finding }: { finding: Finding }) {
  const title = plainTitle(finding.title)
  const fix = fixFor(finding)
  return (
    <li className="border-t border-border py-6 first:border-t-0 last:pb-0 has-[:target]:bg-surface-2 has-[:target]:shadow-[-12px_0_0_var(--surface-2),12px_0_0_var(--surface-2)]">
      <div className="grid gap-x-4 gap-y-2.5 sm:grid-cols-[5.25rem_minmax(0,1fr)]">
        <span
          className="mt-0.5 justify-self-start self-start rounded px-2 py-0.5 font-mono text-xs font-semibold uppercase tracking-wide"
          style={chipStyle(sevColor(finding.severity))}
        >
          {sevLabel(finding.severity)}
        </span>
        <div className="min-w-0 max-w-3xl">
          <h3 id={findingAnchor(finding.id)} tabIndex={-1} className="scroll-mt-16 text-balance text-[17px] font-medium leading-snug text-text">{title}</h3>
          {title !== finding.title && (
            <p className="mt-1 break-words font-mono text-[13px] leading-relaxed text-faint"><Tokens text={finding.title} /></p>
          )}
          <p className="mt-2 text-[15px] leading-relaxed text-muted"><Inline text={finding.description} /></p>
          {finding.evidence && (
            <div className="mt-3">
              <p className="text-[13px] text-faint">O que encontramos</p>
              <pre className={`${PRE} text-muted`}>{finding.evidence}</pre>
            </div>
          )}
          {fix && (
            <div className="mt-4 border-l-2 border-accent-dim pl-4 text-[15px] leading-relaxed text-text">
              <p className="text-[13px] font-semibold text-accent">{finding.severity === 'info' ? 'Sugestão' : 'Como corrigir'}</p>
              <div className="mt-1">
                <FixText text={fix.text} />
                {fix.example && (
                  <div className="mt-3 text-sm text-muted">
                    <p className="text-[13px] text-faint">Exemplo em código</p>
                    <pre className={`${PRE} text-text`}>{fix.example}</pre>
                  </div>
                )}
                {fix.command && <pre className={`${PRE} text-text`}>{fix.command}</pre>}
                {fix.caution && (
                  <p className="mt-2 text-sm text-muted"><span className="text-text">Cuidado ao aplicar:</span> <Inline text={fix.caution} /></p>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </li>
  )
}
