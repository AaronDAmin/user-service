import { Request, Response } from 'express';
import { PrismaClient } from '@prisma/client';
import bcrypt from 'bcrypt';
import {
  signAccessToken,
  signRefreshToken,
  verifyAccessToken,
  verifyRefreshToken,
} from '../utils/jwt';
import { sendResetEmail } from '../utils/email';
import dotenv from 'dotenv';
dotenv.config();  

const prisma = new PrismaClient();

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
    if (!/\S+@\S+\.\S+/.test(email)) {
      throw new Error('Invalid email format.');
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
  } catch (error) {
    console.error('Error registering user:', error);
    res.status(500).json({ error: 'Internal server error' });
  }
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
  } catch (error: any) {
    console.error("Erreur lors de la suppression :", error);

    return res.status(500).json({
      error: "Erreur lors de la suppression de l’utilisateur.",
      detail: error.message || error,
    });
  }
};

// ▸ RESET PASSWORD FLOW
export const requestPasswordReset = async (req: Request, res: Response) => {
  const { email } = req.body;
  try {
    if (!email) {
      return res.status(400).json({ error: 'Email is required' });
    }
    if (!/\S+@\S+\.\S+/.test(email)) {
      return res.status(400).json({ error: 'Invalid email format' });
    } 
    if (email.length > 255) {
      return res.status(400).json({ error: 'Email is too long' });
    }

  const user = await prisma.user.findUnique({ where: { email } });
  if (!user) return res.status(404).json({ error: 'User not found' });

  const otpCode = Math.floor(100000 + Math.random() * 900000).toString(); // 6 chiffres
  const expires = new Date(Date.now() + 1 * 60 * 1000); // 1 minute

  await prisma.user.update({
    where: { email },
    data: {
      passwordResetToken: otpCode,
      passwordResetExpires: expires,
    },
  });

  await sendResetEmail(email, otpCode);
  res.json({ message: 'Reset email sent', passwordResetToken: otpCode, passwordResetExpires: expires });
  } catch (error) {
    console.error('Error sending reset email:', error);
    res.status(500).json({ error: 'Failed to send reset email' });
  }   
};

export const resetPassword = async (req: Request, res: Response) => {
  let { otpCode, newPassword } = req.body;
  otpCode = otpCode.toString().trim();
  if (!newPassword || newPassword.length < 6) {
    return res.status(400).json({ error: 'New password must be at least 6 characters long' });
  }

  if (!otpCode || !newPassword) {
    return res.status(400).json({ error: 'OTP code and new password are required' });
  } 
  
  try {
  const user = await prisma.user.findFirst({
    where: {
      passwordResetToken: otpCode,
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
  // Clear cookies if any
  res.clearCookie('refreshToken', COOKIE_OPTIONS);
  }
  catch (error) {
    console.error('Error resetting password:', error);
    return res.status(500).json({ error: 'Failed to reset password' });
  }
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
  const userId = (req as any).user.id;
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