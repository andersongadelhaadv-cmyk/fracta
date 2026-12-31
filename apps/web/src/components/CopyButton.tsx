'use client'

import { useState } from 'react'

type State = 'idle' | 'ok' | 'fail'

/**
 * Botão de copiar. Avisa o resultado no próprio botão e para leitor de tela. A cópia pode
 * falhar (navegador sem permissão, página sem HTTPS): nesse caso diz o que fazer.
 */
export function CopyButton({
  text,
  label = 'copiar',
  failHint = 'copie à mão',
  className = 'rounded border min-h-8 border-border-strong px-2.5 py-1 font-mono text-[13px] text-muted transition-colors hover:border-accent hover:text-accent',
}: { text: string; label?: string; failHint?: string; className?: string }) {
  const [state, setState] = useState<State>('idle')

  async function copy() {
    let next: State = 'ok'
    try {
      await navigator.clipboard.writeText(text)
    } catch {
      next = 'fail'
    }
    setState(next)
    setTimeout(() => setState('idle'), next === 'ok' ? 2000 : 6000)
  }

  return (
    <span className="relative inline-block shrink-0">
      <button type="button" onClick={copy} className={className}>
        {state === 'ok' ? '✓ copiado' : state === 'fail' ? `falhou: ${failHint}` : label}
      </button>
      <span role="status" className="sr-only">
        {state === 'ok' ? 'Copiado.' : state === 'fail' ? `Não foi possível copiar: ${failHint}.` : ''}
      </span>
    </span>
  )
}
