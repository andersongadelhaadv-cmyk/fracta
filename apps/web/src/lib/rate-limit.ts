import 'server-only'
import { InMemoryRateLimiter } from '@fracta/web-scan'
import { RATE_LIMIT, TARGET_RATE_LIMIT } from './config'

const g = globalThis as unknown as { __fractaRl?: InMemoryRateLimiter; __fractaTargetRl?: InMemoryRateLimiter }

/** Rate-limiter singleton (memória, single-instance no v1). */
export const rateLimiter: InMemoryRateLimiter = (g.__fractaRl ??= new InMemoryRateLimiter(RATE_LIMIT))

/** Limite por site analisado. */
export const targetLimiter: InMemoryRateLimiter = (g.__fractaTargetRl ??= new InMemoryRateLimiter(TARGET_RATE_LIMIT))
