import { GA4_CSP, GA4_ENABLED } from './ga4'

/**
 * Content-Security-Policy do site (aplicada pelo middleware, com nonce por request).
 *
 * script-src continua SÓ 'self' + nonce: o gtag.js do GA4 entra pelo nonce, nunca por
 * host liberado. As únicas origens externas são as de envio do GA4 (connect-src e
 * img-src), e só enquanto `GA4_ENABLED` estiver ligado — ver `GA4_CSP` em lib/ga4.ts.
 */
export function buildCsp(nonce: string): string {
  const ga = GA4_ENABLED
  return [
    `default-src 'self'`,
    `script-src 'self' 'nonce-${nonce}'`,
    `style-src 'self' 'unsafe-inline'`,
    ['img-src', `'self'`, 'data:', ...(ga ? GA4_CSP.img : [])].join(' '),
    `font-src 'self' data:`,
    ['connect-src', `'self'`, ...(ga ? GA4_CSP.connect : [])].join(' '),
    `object-src 'none'`,
    `base-uri 'self'`,
    `form-action 'self'`,
    `frame-ancestors 'self'`,
    `upgrade-insecure-requests`,
  ].join('; ')
}
