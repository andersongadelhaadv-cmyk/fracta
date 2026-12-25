import { createHash, timingSafeEqual } from 'node:crypto'

const sha256 = (s: string) => createHash('sha256').update(s).digest()

/** Confere `Authorization: Bearer <token>` em tempo constante, sem revelar nem o tamanho do token. */
export function hasBearer(req: Request, token: string | undefined): boolean {
  return !!token && timingSafeEqual(sha256(req.headers.get('authorization') ?? ''), sha256(`Bearer ${token}`))
}
