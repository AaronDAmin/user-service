import express from 'express';
import cors from 'cors';
import dotenv from 'dotenv';
import userRoutes from './routes/user.route';

dotenv.config();

const app = express();
app.use(cors({ origin: 'http://localhost:3000',credentials: true }));
app.use(express.json());

app.use('/api/user',userRoutes);
app.get('/api/user', (_req, res) => {
  res.send('Bienvenue sur l\'API de gestion des utilisateurs !');
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`✅ Serveur démarré sur http://localhost:${PORT}`);
});