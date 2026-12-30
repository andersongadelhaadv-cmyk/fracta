/** A URL digitada tem query ou fragmento? O scanner descarta os dois (`withoutSecrets`). */
export function hasIgnoredPart(input: string): boolean {
  return /[?#]./.test(input.trim())
}
