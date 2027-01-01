'use client'

import { useEffect, useState, useRef, useTransition, type ComponentProps } from 'react'
import { useRouter } from 'next/navigation'
import { hasIgnoredPart, looksLikeSite, NOT_A_SITE } from '@/lib/url-hint'
import { NDJSON, readScanStream, stageSpeech, type ScanReply, type StageMap } from '@/lib/scan-stream'
import { ScanStages } from './ScanStages'
import type { ReportView } from './ReportView'

type Inline = { View: typeof ReportView; props: ComponentProps<typeof ReportView> }

export function ScanForm({ autoFocus = false, initialUrl = '' }: { autoFocus?: boolean; initialUrl?: string }) {
  const [url, setUrl] = useState(initialUrl)
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [inline, setInline] = useState<Inline | null>(null)
  const [stages, setStages] = useState<StageMap | null>(null) // só existe com etapa real em curso
  const [opening, startOpening] = useTransition()
  const busy = loading || opening
  const [status, setStatus] = useState('') // só para leitor de tela
  const errRef = useRef<HTMLParagraphElement>(null)
  const focusError = useRef(false)
  const inputRef = useRef<HTMLInputElement>(null)
  const router = useRouter()

  // Depois de o parágrafo existir na tela: com temporizador, o foco chegava antes dele.
  useEffect(() => {
    if (!error || !focusError.current) return
    focusError.current = false
    errRef.current?.focus()
  }, [error])

  async function onSubmit(e: React.FormEvent) {
    e.preventDefault()
    if (busy) return
    const value = url.trim()
    if (!value || !looksLikeSite(value)) {
      setError(value ? NOT_A_SITE : 'Digite o endereço do site. Exemplo: seusite.com.br')
      inputRef.current?.focus()
      return
    }
    setLoading(true)
    setError(null)
    setInline(null)
    setStages(null)
    setStatus('Analisando o site. Pode levar até 30 segundos.')
    let outcome = ''
    let reached = false // o servidor respondeu: dali em diante a culpa não é da conexão do visitante
    try {
      const res = await fetch('/api/scan', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Accept: `${NDJSON}, application/json` },
        body: JSON.stringify({ url: value }),
      })
      reached = true
      const streaming = res.body && res.headers.get('content-type')?.includes(NDJSON)
      const data: ScanReply = !streaming ? await res.json() : await readScanStream(res.body!, (event) => {
        setStages((prev) => ({ ...prev, [event.stage]: event.status }))
        const said = stageSpeech(event)
        if (said) setStatus(said)
      })
      if (!res.ok || data.error) {
        setError(data.error ?? 'Não foi possível analisar agora. Tente novamente.')
        focusError.current = true
        return
      }
      if (data.shareId) {
        outcome = 'Análise pronta. Abrindo o relatório.'
        // Em transição: o botão e as etapas ficam como estão até o relatório aparecer.
        startOpening(() => router.push(`/r/${data.shareId}`))
        return
      }
      if (data.result) {
        // Store indisponível: mostra aqui mesmo. É raro, então o relatório só é baixado nesta hora.
        const { ReportView: View } = await import('./ReportView')
        setInline({ View, props: { result: data.result, summary: data.summary } })
        outcome = 'Análise pronta. O resultado está abaixo.'
      }
    } catch {
      setError(reached
        ? 'A análise foi interrompida antes do fim. Tente de novo em instantes.'
        : 'Falha de rede ao analisar. Verifique sua conexão e tente de novo.')
      focusError.current = true
    } finally {
      setLoading(false)
      setStatus(outcome) // no erro fica vazio: quem fala é o role="alert"
    }
  }

  const ignored = hasIgnoredPart(url)
  const describedBy = [error && 'scan-url-error', ignored && 'scan-url-ignored'].filter(Boolean).join(' ')

  return (
    <div className="relative w-full">
      <form onSubmit={onSubmit} className="flex flex-col gap-2 sm:flex-row">
        <label htmlFor="scan-url" className="sr-only">Endereço do site para analisar</label>
        <input
          ref={inputRef}
          id="scan-url"
          type="text"
          inputMode="url"
          autoComplete="url"
          autoFocus={autoFocus}
          value={url}
          onChange={(e) => { setUrl(e.target.value); setError(null) }}
          placeholder="seusite.com.br"
          aria-busy={busy}
          aria-invalid={!!error}
          aria-describedby={describedBy || undefined}
          className="min-w-0 flex-1 rounded-md border border-[var(--field-border)] bg-bg px-4 py-3 font-mono text-base text-text placeholder:text-faint focus:border-accent focus:outline-none focus:ring-1 focus:ring-accent"
        />
        <button
          type="submit"
          aria-disabled={busy}
          className="whitespace-nowrap rounded-md bg-accent px-6 py-3 font-semibold text-bg transition-colors hover:bg-[var(--accent-hover)] aria-disabled:cursor-progress"
        >
          {/* Os dois textos ocupam o mesmo lugar: a largura do botão, e a do campo, não mudam. */}
          <span className="grid">
            <span className={`col-start-1 row-start-1 ${busy ? 'invisible' : ''}`}>Analisar grátis</span>
            <span className={`col-start-1 row-start-1 ${busy ? '' : 'invisible'}`}>Analisando…</span>
          </span>
        </button>
      </form>
      <p role="status" className="sr-only">{status}</p>
      {ignored && (
        <p id="scan-url-ignored" className="mt-2 text-sm text-muted">
          O que vem depois de <code className="font-mono text-text">?</code> ou <code className="font-mono text-text">#</code> é
          ignorado, para não guardar dados no relatório público.
        </p>
      )}
      {error && (
        <p id="scan-url-error" ref={errRef} tabIndex={-1} role="alert" className="mt-2 text-sm text-[var(--sev-high)]">
          {error}
        </p>
      )}
      {/* As etapas abrem POR CIMA do que vem abaixo: nada na página muda de lugar. */}
      <div className="relative">
        <p className={`mt-2.5 text-[13px] leading-snug text-muted ${busy && stages ? 'invisible' : ''}`}>
          Só lemos páginas públicas, sem alterar nada. Quem tiver o link pode ver o relatório.
        </p>
        {busy && stages && <ScanStages stages={stages} />}
      </div>
      {inline && (
        <div className="mt-8">
          <inline.View {...inline.props} />
        </div>
      )}
    </div>
  )
}
