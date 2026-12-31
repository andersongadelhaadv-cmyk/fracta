import { ZAP_API_URL } from '@/lib/config'

/** Produto irmão (PreviusIA) — com logo, mas não é o CTA principal. Fica na home, fora do relatório. */
export function ZapApiSupporter() {
  return (
    <a
      href={ZAP_API_URL}
      target="_blank"
      rel="noopener noreferrer"
      className="group flex items-start gap-4 rounded-md border border-border bg-surface px-5 py-4 transition-colors hover:border-[var(--accent-line)] sm:items-center"
    >
      {/* eslint-disable-next-line @next/next/no-img-element */}
      <img src="/brand/zap-api-icon.png" alt="" width={36} height={36} className="shrink-0 rounded-md" />
      <span className="min-w-0 flex-1">
        <span className="flex flex-wrap items-baseline gap-x-2">
          <span className="whitespace-nowrap font-medium text-text">ZAP-API</span>
          <span className="text-[13px] text-faint">também da PreviusIA</span>
        </span>
        <span className="mt-0.5 block text-sm leading-relaxed text-muted">
          API de WhatsApp para desenvolvedores, com 7 dias de teste grátis.
        </span>
        <span className="mt-2 block text-sm text-accent group-hover:underline sm:hidden">conhecer →</span>
      </span>
      <span className="hidden shrink-0 text-sm text-accent group-hover:underline sm:block">conhecer →</span>
    </a>
  )
}
