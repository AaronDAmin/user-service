import { Router } from 'express';
import * as auth from '../controllers/user.controller';
import { authenticate } from '../middlewares/user.middleware';

const router = Router();

router.post('/register', auth.registerUser as any);
router.post('/login', auth.loginUser as any);
router.post('/logout', auth.logoutUser as any);
router.post('/refresh-token', auth.refreshToken as any);

router.get('/session', authenticate, auth.getSession);
router.get('/profile', authenticate, auth.getUserProfile);
router.put('/profile', authenticate, auth.updateUserProfile);
router.delete('/me', authenticate, auth.deleteUser);

router.post('/reset-password', auth.requestPasswordReset as any);
router.post('/reset-password/confirm', auth.resetPassword as any);

router.post('/block/:id', auth.blockUser);
router.post('/unblock/:id', auth.unblockUser);
router.get('/login-history', auth.getLoginHistory);
router.get('/check-session', auth.checkSession as any);
export default router;