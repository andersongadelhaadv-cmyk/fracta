import { CopyButton } from './CopyButton'

/** Bloco de código com botão "copiar" (1 clique). */
export function CopyBlock({ text, multiline = false }: { text: string; multiline?: boolean }) {
  return (
    <div className="group relative flex items-start gap-3 rounded-md border border-border bg-surface p-4">
      <pre
        className={`min-w-0 flex-1 overflow-x-auto font-mono text-sm text-text ${multiline ? 'leading-relaxed' : 'whitespace-pre'}`}
      >
        {text}
      </pre>
      <CopyButton text={text} />
    </div>
  )
}
