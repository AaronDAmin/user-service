import { Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcrypt';
import crypto from 'crypto';
import {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
} from '../utils/jwt';
import { sendResetEmail } from '../utils/email';


const prisma = new PrismaClient();

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict' as const,
  path: '/api/user',
  maxAge: 7 * 24 * 60 * 60 * 1000,
};

// ▸ REGISTER
export const registerUser = async (req: Request, res: Response) => {
  const { email, password, firstName,lastName, age, gender } = req.body;
  if (!email || !password || !firstName || !lastName || !age || !gender ) {
    return res.status(400).json({ message: 'All fields are required.' });
  }

  const exists = await prisma.user.findUnique({ where: { email } });
  if (exists) return res.status(409).json({ message: 'Email already exists.' });
 
  const passwordHash = await bcrypt.hash(password, 10);

  const newUser = await prisma.user.create({
    data: {
      email,
      passwordHash,
      profile: { create: { firstName,lastName, age, gender } },
    },
    include: { profile: true },
  });

  const accessToken = signAccessToken(newUser.id);
  const refreshToken = signRefreshToken(newUser.id);
  await prisma.refreshToken.create({
    data: {
      token: refreshToken, userId: newUser.id,
      expiresAt: new Date(Date.now()  + COOKIE_OPTIONS.maxAge),
    },
  });
  res.cookie('refreshToken', refreshToken, COOKIE_OPTIONS).status(201).json({ user: newUser, accessToken, refreshToken });
};

// ▸ LOGIN (set HTTP-only cookie)
export const loginUser = async (req: Request, res: Response) => {
  const { email, password } = req.body;
  const ip = req.ip as string, ua = req.get('User-Agent') || '';
  const user = await prisma.user.findUnique({ where: { email } });
  let success = false;

  if (user && await bcrypt.compare(password, user.passwordHash)) {
    if (user.isBlocked) {
      await prisma.loginHistory.create({ data: { userId: user.id, ip, userAgent: ua, success: false } });
      return res.status(403).json({ error: 'User is blocked.' });
    }
    success = true;
    const accessToken = signAccessToken(user.id);
    const refreshToken = signRefreshToken(user.id);
    await prisma.refreshToken.create({
      data: {
        token: refreshToken, userId: user.id,
        expiresAt: new Date(Date.now()  + COOKIE_OPTIONS.maxAge),
      },
    });
    res.cookie('refreshToken', refreshToken, COOKIE_OPTIONS).json({ accessToken, refreshToken });
  } else {
    res.status(401).json({ error: 'Invalid credentials.' });
  }

  await prisma.loginHistory.create({ data: { userId: user?.id || 0, ip, userAgent: ua, success } });
};

// ▸ REFRESH (read token from cookie)
export const refreshToken = async (req: Request, res: Response) => {
  const tokenFromCookie = req.cookies?.refreshToken;
  if (!tokenFromCookie) return res.status(401).json({ error: 'No token provided'});
  let payload;
  try {
    payload = verifyRefreshToken(tokenFromCookie);
  } catch {
    return res.status(403).json({ error: 'Invalid refresh token' });
  }

  const tokenRecord = await prisma.refreshToken.findUnique({
    where: { token: tokenFromCookie },
  });

  if (!tokenRecord || tokenRecord.expiresAt < new Date()) {
    return res.status(403).json({ error: 'Refresh token expired or not found' });
  }

  // Invalidate old token, issue new one
  await prisma.refreshToken.delete({ where: { token: tokenFromCookie } });

  const newAccess = signAccessToken(payload.userId);
  const newRefresh = signRefreshToken(payload.userId);

  await prisma.refreshToken.create({
    data: {
      token: newRefresh,
      userId: payload.userId,
      expiresAt: new Date(Date.now() + COOKIE_OPTIONS.maxAge),
    },
  });

  res
    .cookie('refreshToken', newRefresh, COOKIE_OPTIONS)
    .json({ accessToken: newAccess });
};

// ▸ LOGOUT (clear cookie)
export const logoutUser = async (req: Request, res: Response) => {
  const token = req.cookies?.refreshToken;
  if (token) {
    await prisma.refreshToken.deleteMany({ where: { token } });
  }
    if (!token) {
    return res.status(400).json({ error: 'No token provided' });
  }
  // Clear cookie
  res
    .clearCookie('refreshToken', COOKIE_OPTIONS)
    .json({ message: 'Logged out successfully' });
};

// ▸ GET SESSION
export const getSession = async (req: Request, res: Response) => {
  const userId = (req as any).userId;
  const user = await prisma.user.findUnique({
    where: { id: userId },
    select: { id: true, email: true, role: true },
  });
  res.json({ user });
};

// ▸ GET & UPDATE PROFILE
export const getUserProfile = async (req: Request, res: Response) => {
  const userId = (req as any).userId;
  const profile = await prisma.profile.findUnique({ where: { userId } });
  res.json({ profile });
};

export const updateUserProfile = async (req: Request, res: Response) => {
  const userId = (req as any).userId;
  const { firstName, age, gender } = req.body;
  const updated = await prisma.profile.update({
    where: { userId },
    data: { firstName, age, gender },
  });
  res.json({ profile: updated });
};

// ▸ DELETE USER
export const deleteUser = async (req: Request, res: Response) => {
  const userId = (req as any).userId;
  await prisma.refreshToken.deleteMany({ where: { userId } });
  await prisma.profile.delete({ where: { userId } });
  await prisma.user.delete({ where: { id: userId } });
  res.json({ message: 'User deleted' });
};

// ▸ RESET PASSWORD FLOW
export const requestPasswordReset = async (req: Request, res: Response) => {
  const { email } = req.body;
  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.json({ message: 'If account exists, email was sent' });

  const token = crypto.randomBytes(32).toString('hex');
  const expires = new Date(Date.now() + 10 * 60 * 1000);

  await prisma.user.update({
    where: { email },
    data: {
      passwordResetToken: token,
      passwordResetExpires: expires,
    },
  });

  await sendResetEmail(email, token);
  res.json({ message: 'Reset email sent' });
};

export const resetPassword = async (req: Request, res: Response) => {
  const { token, newPassword } = req.body;
  const user = await prisma.user.findFirst({
    where: {
      passwordResetToken: token,
      passwordResetExpires: { gt: new Date() },
    },
  });

  if (!user) return res.status(400).json({ error: 'Invalid or expired token' });

  const hash = await bcrypt.hash(newPassword, 10);
  await prisma.user.update({
    where: { id: user.id },
    data: {
      passwordHash: hash,
      passwordResetToken: null,
      passwordResetExpires: null,
    },
  });

  res.json({ message: 'Password updated' });
};

export const checkSession = (req: Request, res: Response) => {
  const token = req.cookies['accessToken'];
  if (!token) return res.status(200).json({ authenticated: false });

  try {
    verifyAccessToken(token);
    res.status(200).json({ authenticated: true });
  } catch (err) {
    res.status(200).json({ authenticated: false });
  }
};

// ▸ LOGIN HISTORY
export const getLoginHistory = async (req: Request, res: Response) => {
  const userId = (req as any).userId;
  const logs = await prisma.loginHistory.findMany({
    where: { userId },
    orderBy: { timestamp: 'desc' },
    take: 20,
  });
  res.json({ history: logs });
};

// ▸ BLOCK / UNBLOCK USER
export const blockUser = async (req: Request, res: Response) => {
  const { id } = req.params;
  await prisma.user.update({ where: { id: Number(id) }, data: { isBlocked: true } });
  res.json({ message: 'User blocked.' });
};

export const unblockUser = async (req: Request, res: Response) => {
  const { id } = req.params;
  await prisma.user.update({ where: { id: Number(id) }, data: { isBlocked: false } });
  res.json({ message: 'User unblocked.' });
};