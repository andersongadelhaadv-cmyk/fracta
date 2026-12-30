import 'server-only'
import { InMemoryRateLimiter } from '@fracta/web-scan'
import { CONFIRM_EMAIL_LIMIT, RATE_LIMIT, SUBSCRIBE_LIMIT, TARGET_RATE_LIMIT } from './config'

const g = globalThis as unknown as { __fractaRl?: InMemoryRateLimiter; __fractaTargetRl?: InMemoryRateLimiter; __fractaConfirmRl?: InMemoryRateLimiter; __fractaSubscribeRl?: InMemoryRateLimiter }

/** Rate-limiter singleton (memória, single-instance no v1). */
export const rateLimiter: InMemoryRateLimiter = (g.__fractaRl ??= new InMemoryRateLimiter(RATE_LIMIT))

/** Limite por site analisado. */
export const targetLimiter: InMemoryRateLimiter = (g.__fractaTargetRl ??= new InMemoryRateLimiter(TARGET_RATE_LIMIT))

/** Teto global de e-mails de confirmação. */
export const confirmLimiter: InMemoryRateLimiter = (g.__fractaConfirmRl ??= new InMemoryRateLimiter(CONFIRM_EMAIL_LIMIT))

/** Pedidos de monitoramento por IP. */
export const subscribeLimiter: InMemoryRateLimiter = (g.__fractaSubscribeRl ??= new InMemoryRateLimiter(SUBSCRIBE_LIMIT))
