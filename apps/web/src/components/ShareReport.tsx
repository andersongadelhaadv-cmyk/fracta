'use client'

import { useState } from 'react'
import { CopyButton } from './CopyButton'

const BTN = 'min-h-10 [@media(pointer:coarse)]:min-h-11 rounded-md border border-border-strong px-4 py-2 text-sm font-medium text-text transition-colors hover:border-accent hover:text-accent'

/** Mandar o relatório a alguém. No celular abre o menu do aparelho; onde ele não existe, copia o link. */
export function ShareReport({ url, title, message }: { url: string; title: string; message: string }) {
  const [state, setState] = useState<'idle' | 'ok' | 'fail'>('idle')

  async function share() {
    if (typeof navigator.share === 'function') {
      try {
        await navigator.share({ title, url })
        return
      } catch (e) {
        if (e instanceof DOMException && e.name === 'AbortError') return // a pessoa fechou o menu
      }
    }
    let next: 'ok' | 'fail' = 'ok'
    try {
      await navigator.clipboard.writeText(url)
    } catch {
      next = 'fail'
    }
    setState(next)
    setTimeout(() => setState('idle'), next === 'ok' ? 2000 : 6000)
  }

  return (
    <div className="mt-5 flex flex-wrap gap-2">
      <button type="button" onClick={share} className={BTN}>
        {state === 'ok' ? '✓ link copiado' : state === 'fail' ? 'falhou: copie o endereço da página' : 'Compartilhar'}
      </button>
      <span role="status" className="sr-only">
        {state === 'ok' ? 'Link copiado.' : state === 'fail' ? 'Não foi possível copiar: use o endereço da página.' : ''}
      </span>
      <CopyButton text={message} label="Copiar mensagem para quem cuida do site" failHint="compartilhe o link" className={BTN} />
    </div>
  )
}
