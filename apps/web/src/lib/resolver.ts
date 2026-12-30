import 'server-only'
import { createNetworkResolver } from '@fracta/web-scan'

/** Todo nome de host enviado por visitante passa por aqui: não ocupa thread e tem prazo. */
export const resolveHost = createNetworkResolver()
