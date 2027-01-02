/** Empresa que opera o Fracta e responde pelos dados (controladora). Mesmos dados públicos dos outros sites da PreviusIA. */
export const COMPANY_NAME = 'PREVIUSIA SERVICO DIGITAL LTDA'
export const COMPANY_CNPJ = '42.130.949/0001-56'

/** Canal de privacidade publicado na política. */
export const PRIVACY_EMAIL = 'contato@previusia.com.br'

/** Prazo prometido, na política e no relatório, para tirar um relatório do ar. */
export const REMOVAL_DAYS = 15

/** E-mail pronto para pedir a remoção. O id no assunto diz qual relatório apagar. */
export function removalMailto(shareId?: string): string {
  const subject = shareId ? `Remoção do relatório ${shareId}` : 'Remoção de relatório'
  return `mailto:${PRIVACY_EMAIL}?subject=${encodeURIComponent(subject)}`
}
