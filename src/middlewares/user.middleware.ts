import { Request, Response, NextFunction } from 'express';
import { prisma } from '../utils/prisma';
import { verifyAccessToken } from '../utils/jwt';

// Returns the user behind the Bearer token, or null if the token is missing,
// invalid, revoked by a password change, or if the account is blocked.
export const findCurrentUser = async (req: Request) => {
  const authHeader = req.headers.authorization;
  if (!authHeader?.startsWith('Bearer ')) return null;

  let payload;
  try {
    payload = verifyAccessToken(authHeader.slice('Bearer '.length));
  } catch {
    return null;
  }

  const user = await prisma.user.findUnique({
    where: { id: payload.userId },
    select: { id: true, role: true, isBlocked: true, tokenVersion: true },
  });
  if (!user || user.isBlocked) return null;
  if ((payload.tokenVersion ?? 0) !== user.tokenVersion) return null;
  return { id: user.id, role: user.role };
};

export const authenticate = async (req: Request, res: Response, next: NextFunction) => {
  const user = await findCurrentUser(req);
  if (!user) {
    res.status(401).json({ error: 'Missing or invalid token' });
    return;
  }
  (req as any).user = user;
  next();
};

export const requireAdmin = (req: Request, res: Response, next: NextFunction) => {
  if ((req as any).user?.role !== 'ADMIN') {
    res.status(403).json({ error: 'Admin role required' });
    return;
  }
  next();
};
