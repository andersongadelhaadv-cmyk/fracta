import { apiError, preflight } from '@/lib/api-v1'

export const dynamic = 'force-dynamic'

/** Endereço que não existe na API: erro em JSON, não a página 404 do site. */
const missing = () => apiError(404, 'not_found', 'Rota inexistente. Veja https://fracta.pro/docs/api.')
export { missing as GET, missing as POST, missing as PUT, missing as PATCH, missing as DELETE }
// Sem o preflight aceito, o navegador esconderia o 404 de quem chama.
export const OPTIONS = () => preflight('GET, POST, PUT, PATCH, DELETE')
