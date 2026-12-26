import { Router } from 'express';
import * as auth from '../controllers/user.controller';
import { authenticate, requireAdmin } from '../middlewares/user.middleware';
import { loginLimiter, resetConfirmLimiter, resetRequestLimiter } from '../middlewares/rateLimit.middleware';

const router = Router();
// Routes pour l'authentification des utilisateurs
router.post('/register', auth.registerUser as any);
router.post('/login', loginLimiter, auth.loginUser as any);
router.post('/logout', auth.logoutUser as any);
router.post('/refresh-token', auth.refreshToken as any);
// routes pour la gestion des utilisateurs
router.get('/session', authenticate, auth.getSession as any);
router.get('/profile', authenticate, auth.getUserProfile as any);
router.patch('/profile', authenticate, auth.updateUserProfile as any);
router.delete('/delete', authenticate, auth.deleteUser as any);
// Routes pour la gestion des mot de passe
router.post('/reset-password', resetRequestLimiter, auth.requestPasswordReset as any);
router.post('/reset-password-confirm', resetConfirmLimiter, auth.resetPassword as any);
// Routes pour la gestion des rôles et permissions
router.post('/block/:id', authenticate, requireAdmin, auth.blockUser as any);
router.post('/unblock/:id', authenticate, requireAdmin, auth.unblockUser as any);
router.get('/login-history', authenticate, auth.getLoginHistory as any);
router.get('/check-session', auth.checkSession as any);

export default router;