import { Request, Response } from 'express';
import { PrismaClient } from '../generated/prisma'

import bcrypt from 'bcrypt';

const prisma = new PrismaClient();

export const registerUser = async (req: Request, res: Response) => {
  // Inscription d'un utilisateur :
  const { email, password, firstName, age, gender } = req.body;
  // - Valider les données d'entrée
  if (!email || !password || !firstName || !age || !gender) {
    return res.status(400).json({ message: 'all inputs are required !' });
  }
  // - Hasher le mot de passe
  const hashPassword = await bcrypt.hash(password, 10);
  // - Enregistrer les données dans la base de données
  const newUser = await prisma.user.create({
    data: {
      email,
      password: hashPassword,
      createdAt: new Date(),
      updatedAt: new Date(),
      Profile: {
        create: {
          firstName,
          age,
          gender
        }
      }
    },
    include: {
      Profile: true
    }
  });
  res.status(200).json({ message: 'registerUser called', newUser });
};

export const loginUser = async (req: Request, res: Response) => {
  // Connexion d'un utilisateur :
  // - Vérifier l'existence de l'utilisateur
  // - Comparer le mot de passe haché
  // - Générer un token JWT
  res.status(200).json({ message: 'loginUser called' });
};

export const logoutUser = (req: Request, res: Response) => {
  // Déconnexion de l'utilisateur :
  // - Supprimer ou invalider le token côté client
  res.status(200).json({ message: 'logoutUser called' });
};

export const refreshToken = async (req: Request, res: Response) => {
  // Rafraîchissement du token :
  // - Vérifier la validité du token de rafraîchissement
  // - Générer un nouveau token JWT
  res.status(200).json({ message: 'refreshToken called' });
};

export const getUserProfile = async (req: Request, res: Response) => {
  // Récupérer le profil utilisateur :
  // - Extraire l'utilisateur à partir du token JWT
  // - Retourner les informations du profil
  res.status(200).json({ message: 'getUserProfile called' });
};

export const updateUserProfile = async (req: Request, res: Response) => {
  // Mettre à jour le profil utilisateur :
  // - Valider les données mises à jour
  // - Modifier les informations dans la base de données
  res.status(200).json({ message: 'updateUserProfile called' });
};

export const deleteUser = async (req: Request, res: Response) => {
  // Supprimer un compte utilisateur :
  // - Vérifier l'identité de l'utilisateur
  // - Supprimer le compte dans la base de données
  res.status(200).json({ message: 'deleteUser called' });
};

export const requestPasswordReset = async (req: Request, res: Response) => {
  // Demander une réinitialisation de mot de passe :
  // - Vérifier l'existence de l'utilisateur
  // - Générer un token de réinitialisation
  // - Envoyer un e-mail avec le lien sécurisé
  res.status(200).json({ message: 'requestPasswordReset called' });
};

export const resetPassword = async (req: Request, res: Response) => {
  // Réinitialiser le mot de passe :
  // - Valider le token de réinitialisation
  // - Mettre à jour le mot de passe dans la base de données
  res.status(200).json({ message: 'resetPassword called' });
};

export const assignRole = async (req: Request, res: Response) => {
  // Affecter un rôle à un utilisateur :
  // - Vérifier les permissions de l'utilisateur actuel
  // - Mettre à jour le rôle dans la base de données
  res.status(200).json({ message: 'assignRole called' });
};

export const getPermissions = async (req: Request, res: Response) => {
  // Récupérer les permissions utilisateur :
  // - Retourner les permissions basées sur le rôle de l'utilisateur
  res.status(200).json({ message: 'getPermissions called' });
};

export const checkSession = (req: Request, res: Response) => {
  // Vérifier l'état de session :
  // - Valider le token JWT
  // - Retourner un statut de session valide ou invalide
  res.status(200).json({ message: 'checkSession called' });
};

export const blockUser = async (req: Request, res: Response) => {
  // Bloquer un utilisateur :
  // - Marquer l'utilisateur comme bloqué dans la base de données
  res.status(200).json({ message: 'blockUser called' });
};

export const unblockUser = async (req: Request, res: Response) => {
  // Débloquer un utilisateur :
  // - Retirer le statut de blocage dans la base de données
  res.status(200).json({ message: 'unblockUser called' });
};

export const trackLogin = async (req: Request, res: Response) => {
  // Suivre les connexions utilisateur :
  // - Enregistrer les tentatives de connexion réussies ou échouées
  res.status(200).json({ message: 'trackLogin called' });
};

export const getLoginHistory = async (req: Request, res: Response) => {
  // Récupérer l'historique des connexions :
  // - Rechercher et retourner les tentatives de connexion
  res.status(200).json({ message: 'getLoginHistory called' });
};
