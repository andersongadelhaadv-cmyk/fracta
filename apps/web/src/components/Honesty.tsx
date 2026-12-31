import type { PassiveScanResult } from '@fracta/web-scan'

const CHECK_LABEL: Record<string, string> = {
  'security-headers': 'Proteções do navegador (headers)',
  https: 'HTTPS e certificado',
  'http-redirect': 'Redirecionamento de HTTP para HTTPS',
  'cookies+lgpd': 'Cookies e sinais de LGPD',
  'email-dns': 'Proteção de e-mail (SPF, DMARC, DKIM)',
}

/**
 * A honestidade como UI: veredito inconclusivo e checks que não rodaram aparecem
 * explicitamente — JAMAIS como verde. "Ausência de achado não é segurança."
 */
export function Honesty({ result }: { result: PassiveScanResult }) {
  const skipped = result.checks.filter((c) => c.status === 'skipped')

  return (
    <div className="space-y-4">
      {result.verdict === 'inconclusive' && (
        <div className="rounded-md border border-[var(--na-line)] bg-surface p-5 sm:px-7">
          <h2 className="text-lg font-semibold text-text">Não foi possível avaliar este site</h2>
          <p className="mt-1 max-w-3xl text-[15px] leading-relaxed text-muted">
            O site está fora do ar, bloqueou a leitura ou demorou demais. Isto <strong className="text-text">não</strong> quer
            dizer que ele está seguro: quer dizer que <strong className="text-text">não foi verificado</strong>. Por isso não há nota.
          </p>
        </div>
      )}
      {skipped.length > 0 && (
        <div className="rounded-md border border-dashed border-border-strong bg-bg p-5 sm:px-7">
          <h2 className="text-[15px] font-medium text-text">O que não foi verificado</h2>
          <ul className="mt-2 space-y-1 text-[15px] text-muted">
            {skipped.map((c) => (
              <li key={c.name}><span className="font-mono text-faint" aria-hidden>○</span> {CHECK_LABEL[c.name] ?? c.name}</li>
            ))}
          </ul>
        </div>
      )}
    </div>
  )
}
