import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import cookieParser from 'cookie-parser';

import userRoutes from './routes/user.route';

dotenv.config();

const app = express();
// Number of reverse proxies in front of the app. Rate limits need the real client IP.
app.set('trust proxy', Number(process.env.TRUST_PROXY) || 0);
app.use(cors({ origin: 'http://localhost:3000',credentials: true }));
app.use(express.json());
app.use(cookieParser());
// app.use(express.urlencoded({ extended: true }));
app.use('/api/user',userRoutes);
app.get('/api/user', (_req, res) => {
  res.send('Bienvenue sur l\'API de gestion des utilisateurs !');
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`✅ Serveur démarré sur http://localhost:${PORT}`);
});