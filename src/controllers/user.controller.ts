import { Request, Response } from 'express';
import { randomInt } from 'crypto';
import bcrypt from 'bcrypt';
import {
  signAccessToken,
  signRefreshToken,
  verifyRefreshToken,
} from '../utils/jwt';
import { sendResetEmail } from '../utils/email';
import { prisma } from '../utils/prisma';
import { findCurrentUser } from '../middlewares/user.middleware';
import dotenv from 'dotenv';
dotenv.config();  

const RESET_CODE_LIFETIME = 10 * 60 * 1000;
const RESET_CODE_COOLDOWN = 60 * 1000;
const RESET_CODE_MAX_ATTEMPTS = 5;

const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === 'production',
  sameSite: 'strict' as const,
  path: '/',
  maxAge: 7 * 24 * 60 * 60 * 1000,
};

// ▸ REGISTER
export const registerUser = async (req: Request, res: Response) => {
  const { email, password, userName, age, gender } = req.body;
  if (!email || !password || !userName || !age || !gender ) {
    return res.status(400).json({ message: 'All fields are required.' });
  }
  try {
    if (typeof email !== 'string' || !/\S+@\S+\.\S+/.test(email)) {
      return res.status(400).json({ message: 'Invalid email format.' });
    }
    if (typeof password !== 'string' || password.length < 6) {
      return res.status(400).json({ message: 'Password must be at least 6 characters long.' });
    }
    const exists = await prisma.user.findUnique({ where: { email } });
    if (exists) return res.status(409).json({ message: 'Email already exists.' });

  const passwordHash = await bcrypt.hash(password, 10);
  const newUser = await prisma.user.create({
    data: {
      email,
      passwordHash,
      profile: { create: { userName, age, gender } },
    },
    // Never select passwordHash or the reset code here: this goes to the client.
    select: { id: true, email: true, role: true, tokenVersion: true, createdAt: true, profile: true },
  });

  const { tokenVersion, ...publicUser } = newUser;
  const accessToken = signAccessToken(newUser.id, tokenVersion);
  const refreshToken = signRefreshToken(newUser.id);
  await prisma.refreshToken.create({
    data: {
      token: refreshToken, userId: newUser.id,
      expiresAt: new Date(Date.now()  + COOKIE_OPTIONS.maxAge),
    },
  });
  res.cookie('refreshToken', refreshToken, COOKIE_OPTIONS).status(201).json({ user: publicUser, accessToken, refreshToken });
  } catch (error) {
    console.error('Error registering user:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
};

// ▸ LOGIN (set HTTP-only cookie)
export const loginUser = async (req: Request, res: Response) => {
  const { email, password } = req.body;
  if (typeof email !== 'string' || typeof password !== 'string') {
    return res.status(400).json({ error: 'Email and password are required.' });
  }
  const ip = req.ip as string, ua = req.get('User-Agent') || '';
  const user = await prisma.user.findUnique({ where: { email } });
  let success = false;

  if (user && await bcrypt.compare(password, user.passwordHash)) {
    if (user.isBlocked) {
      await prisma.loginHistory.create({ data: { userId: user.id, ip, userAgent: ua, success: false } });
      return res.status(403).json({ error: 'User is blocked.' });
    }
    success = true;
    const accessToken = signAccessToken(user.id, user.tokenVersion);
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

  // History belongs to an account, so attempts on unknown emails are not recorded.
  if (user) {
    await prisma.loginHistory.create({ data: { userId: user.id, ip, userAgent: ua, success } });
  }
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
    include: { user: { select: { isBlocked: true, tokenVersion: true } } },
  });

  if (!tokenRecord || tokenRecord.expiresAt < new Date()) {
    return res.status(403).json({ error: 'Refresh token expired or not found' });
  }

  if (tokenRecord.user.isBlocked) {
    return res.status(403).json({ error: 'User is blocked.' });
  }

  // Invalidate old token, issue new one. If two requests race, only one wins.
  const { count } = await prisma.refreshToken.deleteMany({ where: { token: tokenFromCookie } });
  if (count === 0) {
    return res.status(403).json({ error: 'Refresh token expired or not found' });
  }

  const newAccess = signAccessToken(payload.userId, tokenRecord.user.tokenVersion);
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
  try {
    if (token) {
      await prisma.refreshToken.deleteMany({ where: { token } });
    }
    if (!token) {
      return res.status(400).json({ error: 'No token provided' });
    }
  } catch (error) {
    return res.status(500).json({ error: 'Failed to logout' });
  }
  // Clear cookie
  res
    .clearCookie('refreshToken', COOKIE_OPTIONS)
    .json({ message: 'Logged out successfully' });
};

// ▸ GET SESSION
export const getSession = async (req: Request, res: Response) => {
  const userId = (req as any).user.id;
  try {
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const user = await prisma.user.findUnique({
      where: { id: userId },
      select: { id: true, email: true, role: true },
    });
    res.json({ user });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get session' });
  }
};

// ▸ GET & UPDATE PROFILE
export const getUserProfile = async (req: Request, res: Response) => {

  const userId = (req as any).user.id;
  
  try {
    if (!userId) {
      return res.status(401).json({ error: 'Unauthorized' });
    }
    const profile = await prisma.profile.findUnique({ where: { userId } });
    res.json({ profile });
  } catch (error) {
    res.status(500).json({ error: 'Failed to get user profile' });
  }
};

export const updateUserProfile = async (req: Request, res: Response) => {
    const userId = (req as any).user.id;
    const allowedFields = ['userName', 'age', 'gender', 'bio', 'avatarUrl', 'phone', 'birthday', 'address', 'country', 'city', 'postalCode'];
    const receivedFields = Object.keys(req.body);

    try {
        const invalidFields = receivedFields.filter(field => !allowedFields.includes(field));
        if (invalidFields.length > 0) {
            return res.status(400).json({
                error: `Champs non autorisés : ${invalidFields.join(', ')}`,
                allowedFields
            });
        }

        const hasValidFields = receivedFields.some(field => allowedFields.includes(field));
        if (!hasValidFields) {
            return res.status(400).json({ error: 'Aucune donnée valide à mettre à jour' });
        }

        const dataToUpdate = { ...req.body };
        if (dataToUpdate.age) {
            const age = parseInt(dataToUpdate.age, 10);
            if (isNaN(age)) {
                return res.status(400).json({ error: 'Age doit être un nombre' });
            }
            dataToUpdate.age = age;
        }

        if (dataToUpdate.gender) {
            const gender = dataToUpdate.gender.toLowerCase();
            if (!['male', 'female'].includes(gender)) {
                return res.status(400).json({ error: 'Genre non valide' });
            }
            dataToUpdate.gender = gender;
        }

        if (dataToUpdate.userName) {
            dataToUpdate.userName = dataToUpdate.userName.trim();
        }
        if (dataToUpdate.phone) {
            const phoneRegex = /^\+?[1-9]\d{1,14}$/; // E.164 format
            if (!phoneRegex.test(dataToUpdate.phone)) {
                return res.status(400).json({ error: 'Numéro de téléphone non valide' });
            }
        }
        if (dataToUpdate.birthday) {
            const birthday = new Date(dataToUpdate.birthday);
            if (isNaN(birthday.getTime())) {
                return res.status(400).json({ error: 'Date de naissance non valide' });
            }
            dataToUpdate.birthday = birthday;
        }
        if (dataToUpdate.postalCode) {
            const postalCodeRegex = /^[0-9]{5}(?:-[0-9]{4})?$/; // US ZIP code format
            if (!postalCodeRegex.test(dataToUpdate.postalCode)) {
                return res.status(400).json({ error: 'Code postal non valide' });
            }
        }
        if (dataToUpdate.country) {
            dataToUpdate.country = dataToUpdate.country.trim();
        } 
        if (dataToUpdate.city) {
            dataToUpdate.city = dataToUpdate.city.trim();
        }
        if (dataToUpdate.address) {
            dataToUpdate.address = dataToUpdate.address.trim();
        }
        if (dataToUpdate.avatarUrl) {
            const urlRegex = /^(https?:\/\/)?([\da-z.-]+)\.([a-z.]{2,6})([\/\w .-]*)*\/?$/;
            if (!urlRegex.test(dataToUpdate.avatarUrl)) {
                return res.status(400).json({ error: 'URL de l\'avatar non valide' });
            }
        }
        // Update profile
        const existingProfile = await prisma.profile.findUnique({ where: { userId } });
        if (!existingProfile) {
            return res.status(404).json({ error: 'Profile not found' });
        }
        // Ensure at least one field is being updated
        const updatedProfile = await prisma.profile.update({
            where: { userId },
            data: dataToUpdate
        });

        return res.json({ success: true, profile: updatedProfile });

    } catch (error) {
        console.error(error);
        return res.status(500).json({ error: 'Failed to update profile' });
    }
};

// ▸ DELETE USER

export const deleteUser = async (req: Request, res: Response) => {
  const userId = (req as any).user?.id;

  if (!userId) {
    return res.status(401).json({ error: "Utilisateur non authentifié." });
  }

  try {
    const user = await prisma.user.findUnique({ where: { id: userId } });

    if (!user) {
      return res.status(404).json({ error: "Utilisateur introuvable." });
    }

    await prisma.user.delete({ where: { id: userId } });
    // Supprimer les tokens de rafraîchissement associés
    res.clearCookie('refreshToken', COOKIE_OPTIONS);

    return res.json({ message: "Utilisateur supprimé avec succès (cascade effectuée)." });
  } catch (error) {
    console.error("Erreur lors de la suppression :", error);

    return res.status(500).json({
      error: "Erreur lors de la suppression de l’utilisateur.",
    });
  }
};

// ▸ RESET PASSWORD FLOW
export const requestPasswordReset = async (req: Request, res: Response) => {
  const { email } = req.body;
  if (typeof email !== 'string' || !email) {
    return res.status(400).json({ error: 'Email is required' });
  }
  if (!/\S+@\S+\.\S+/.test(email)) {
    return res.status(400).json({ error: 'Invalid email format' });
  }
  if (email.length > 255) {
    return res.status(400).json({ error: 'Email is too long' });
  }

  // Same answer in every case, so nobody can find out which emails have an account.
  const answer = { message: 'If this account exists, a reset code has been sent.' };

  try {
    const now = Date.now();
    const code = randomInt(100000, 1000000).toString();
    const codeHash = await bcrypt.hash(code, 10);

    // One code per minute and per account. The condition is part of the update,
    // so parallel requests cannot each get a fresh set of attempts.
    const { count } = await prisma.user.updateMany({
      where: {
        email,
        OR: [
          { passwordResetExpires: null },
          { passwordResetExpires: { lte: new Date(now + RESET_CODE_LIFETIME - RESET_CODE_COOLDOWN) } },
        ],
      },
      data: {
        passwordResetToken: codeHash,
        passwordResetExpires: new Date(now + RESET_CODE_LIFETIME),
        passwordResetAttempts: 0,
      },
    });

    // Not awaited: the response time must not reveal that an email was sent.
    if (count === 1) void sendResetEmail(email, code);
    res.json(answer);
  } catch (error) {
    console.error('Error requesting password reset:', error);
    res.status(500).json({ error: 'Failed to request password reset' });
  }
};

export const resetPassword = async (req: Request, res: Response) => {
  const { email, otpCode, newPassword } = req.body;
  const code = String(otpCode ?? '').trim();
  if (typeof email !== 'string' || !email || !code) {
    return res.status(400).json({ error: 'Email and OTP code are required' });
  }
  if (typeof newPassword !== 'string' || newPassword.length < 6) {
    return res.status(400).json({ error: 'New password must be at least 6 characters long' });
  }

  try {
    // Count the attempt before checking the code, so parallel guesses are all counted.
    const { count } = await prisma.user.updateMany({
      where: {
        email,
        passwordResetToken: { not: null },
        passwordResetExpires: { gt: new Date() },
        passwordResetAttempts: { lt: RESET_CODE_MAX_ATTEMPTS },
      },
      data: { passwordResetAttempts: { increment: 1 } },
    });
    const user = count === 1 ? await prisma.user.findUnique({ where: { email } }) : null;
    if (!user?.passwordResetToken || !(await bcrypt.compare(code, user.passwordResetToken))) {
      return res.status(400).json({ error: 'Invalid or expired code' });
    }

    const passwordHash = await bcrypt.hash(newPassword, 10);
    // The code is part of the condition, so it can only be used once.
    const updated = await prisma.user.updateMany({
      where: { id: user.id, passwordResetToken: user.passwordResetToken },
      data: {
        passwordHash,
        passwordResetToken: null,
        passwordResetExpires: null,
        passwordResetAttempts: 0,
        tokenVersion: { increment: 1 }, // revokes every access token
      },
    });
    if (updated.count === 0) {
      return res.status(400).json({ error: 'Invalid or expired code' });
    }
    await prisma.refreshToken.deleteMany({ where: { userId: user.id } });

    res.clearCookie('refreshToken', COOKIE_OPTIONS).json({ message: 'Password updated' });
  } catch (error) {
    console.error('Error resetting password:', error);
    res.status(500).json({ error: 'Failed to reset password' });
  }
};

export const checkSession = async (req: Request, res: Response) => {
  res.json({ authenticated: (await findCurrentUser(req)) !== null });
};

// ▸ LOGIN HISTORY
export const getLoginHistory = async (req: Request, res: Response) => {
  const userId = (req as any).user.id;
  const logs = await prisma.loginHistory.findMany({
    where: { userId },
    orderBy: { timestamp: 'desc' },
    take: 20,
  });
  res.json({ history: logs });
};

// ▸ BLOCK / UNBLOCK USER (admin only)
const setBlocked = async (req: Request, res: Response, isBlocked: boolean) => {
  const id = Number(req.params.id);
  if (!Number.isInteger(id)) return res.status(400).json({ error: 'Invalid user id' });

  const { count } = await prisma.user.updateMany({ where: { id }, data: { isBlocked } });
  if (count === 0) return res.status(404).json({ error: 'User not found' });

  if (isBlocked) await prisma.refreshToken.deleteMany({ where: { userId: id } });
  res.json({ message: isBlocked ? 'User blocked.' : 'User unblocked.' });
};

export const blockUser = (req: Request, res: Response) => setBlocked(req, res, true);
export const unblockUser = (req: Request, res: Response) => setBlocked(req, res, false);
