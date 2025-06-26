import { Router } from 'express';
import { 
    loginUser,
    registerUser,
    assignRole,
    blockUser,
    checkSession,
    deleteUser,
    getLoginHistory,
    getPermissions,
    getUserProfile,
    logoutUser,
    refreshToken,
    requestPasswordReset,
    resetPassword,
    trackLogin,
    unblockUser,
    updateUserProfile
        } from '../controllers/user.controller';


const userRoutes = Router();

userRoutes.post('/login', loginUser);
userRoutes.post('/register', registerUser as any);
userRoutes.post('/assign-role', assignRole);
userRoutes.post('/block', blockUser);
userRoutes.post('/unblock', unblockUser);
userRoutes.post('/delete', deleteUser);
userRoutes.get('/profile', getUserProfile);
userRoutes.put('/profile', updateUserProfile);
userRoutes.get('/permissions', getPermissions);
userRoutes.get('/login-history', getLoginHistory);
userRoutes.post('/logout', logoutUser);
userRoutes.post('/refresh-token', refreshToken);
userRoutes.post('/request-password-reset', requestPasswordReset);
userRoutes.post('/reset-password', resetPassword);
userRoutes.post('/track-login', trackLogin);
userRoutes.get('/check-session', checkSession);

export default userRoutes;