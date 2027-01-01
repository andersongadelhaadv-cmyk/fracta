import { CopyButton } from './CopyButton'
import { Tokens } from './Tokens'

/**
 * Bloco de código com botão "copiar" (1 clique). Várias linhas: o botão tem barra própria e o
 * código usa a largura toda. Uma linha: quebra, em vez de sumir atrás do botão.
 */
export function CopyBlock({ text, name = text.includes('\n') ? undefined : text }: { text: string; name?: string }) {
  if (text.includes('\n')) {
    return (
      <div className="overflow-hidden rounded-md border border-border bg-surface">
        <div className="flex justify-end border-b border-border px-3 py-2"><CopyButton text={text} name={name} /></div>
        <pre tabIndex={0} className="overflow-x-auto p-4 font-mono text-[13px] leading-relaxed text-text sm:text-sm">{text}</pre>
      </div>
    )
  }
  return (
    <div className="flex items-center gap-3 rounded-md border border-border bg-surface p-3 pl-4">
      <pre className="min-w-0 flex-1 whitespace-pre-wrap break-words font-mono text-[13px] leading-relaxed text-text sm:text-sm"><Tokens text={text} /></pre>
      <CopyButton text={text} name={name} />
    </div>
  )
}
