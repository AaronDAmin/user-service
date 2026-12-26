import { rateLimit } from 'express-rate-limit';

const perIp = (limit: number, skipSuccessfulRequests = false) =>
  rateLimit({
    windowMs: 15 * 60 * 1000,
    limit,
    skipSuccessfulRequests,
    standardHeaders: true,
    legacyHeaders: false,
    message: { error: 'Too many attempts. Try again later.' },
  });

export const loginLimiter = perIp(10, true); // counts failed sign-ins only
export const resetRequestLimiter = perIp(5);
export const resetConfirmLimiter = perIp(10);
