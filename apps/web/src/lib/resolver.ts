import 'server-only'
import { createNetworkResolver } from '@fracta/web-scan'

/** Todo nome de host enviado por visitante passa por aqui: não ocupa thread e tem prazo. */
export const resolveHost = createNetworkResolver()

/** O DNS não respondeu: falha temporária, diferente de host inexistente ou endereço interno. */
export const isDnsUnavailable = (e: unknown): boolean => (e as { code?: unknown } | null)?.code === 'dns_unavailable'

export const DNS_UNAVAILABLE_MESSAGE = 'Não foi possível consultar o DNS deste endereço agora. Tente de novo em instantes.'
