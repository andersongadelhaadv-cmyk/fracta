/** A URL digitada tem query ou fragmento? O scanner descarta os dois (`withoutSecrets`). */
export function hasIgnoredPart(input: string): boolean {
  return /[?#]./.test(input.trim())
}

export const NOT_A_SITE = 'Isso não parece o endereço de um site. Exemplo: seusite.com.br'

/**
 * O texto pode ser o endereço de um site? Vale no formulário (resposta na hora) e no servidor.
 * Só orienta quem digitou errado: quem decide o que pode ser analisado é `validateScanUrl`.
 */
export function looksLikeSite(input: string): boolean {
  const raw = input.trim()
  try {
    // O navegador troca espaço por %20 em alguns casos; nenhum domínio tem espaço.
    const { hostname } = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : `https://${raw}`)
    return /[.:]/.test(hostname) && !/\s|%/.test(hostname)
  } catch {
    return false
  }
}
