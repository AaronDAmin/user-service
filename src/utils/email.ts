import nodemailer from "nodemailer";
import dotenv from "dotenv";

dotenv.config();

const transporter = nodemailer.createTransport({
  host: process.env.EMAIL_HOST,
  port: Number(process.env.EMAIL_PORT),
  secure: false, // true pour port 465, false pour 587
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS,
  },
    tls: {
    rejectUnauthorized: false, // 🚨 autorise les certificats auto-signés
  },
});

export const sendResetEmail = async (to: string, otp: string) => {
  const mailOptions = {
    from: `"WAP.NET Support" <${process.env.EMAIL_USER}>`,
    to,
    subject: "🔐 Réinitialisation de mot de passe - Code OTP",
    html: `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto;">
        <h2 style="color: #2c3e50;">Réinitialisation de votre mot de passe</h2>
        <p>Bonjour,</p>
        <p>Vous avez demandé à réinitialiser votre mot de passe pour votre compte sur <strong>BuyIn</strong>.</p>
        <p>Veuillez utiliser le code OTP ci-dessous pour continuer :</p>
        <div style="font-size: 24px; font-weight: bold; padding: 10px; background: #f1f1f1; text-align: center; border-radius: 5px;">
          ${otp}
        </div>
        <p>Ce code est valable pendant <strong>10 minutes</strong>.</p>
        <p>Si vous n'avez pas fait cette demande, vous pouvez ignorer cet e-mail.</p>
        <br/>
        <p>– L’équipe WAP.NET</p>
      </div>
    `,
  };
  try {
    await transporter.sendMail(mailOptions);
    console.log(`Reset email sent to ${to}`); // Log pour le débogage
  } catch (error) {
    console.error(`Failed to send reset email to ${to}:`, error);
  }
};

export const sendWelcomeEmail = async (to: string, username: string) => {
  const mailOptions = {
    from: `"WAP.NET Support" <${process.env.EMAIL_USER}>`,
    to,
    subject: "🎉 Bienvenue sur WAP.NET !",
    html: `
      <div style="font-family: Arial, sans-serif; max-width: 600px; margin: auto;">
        <h2 style="color: #2c3e50;">Bienvenue, ${username} !</h2>
        <p>Merci de vous être inscrit sur <strong>WAP.NET</strong>.</p>
        <p>Nous sommes ravis de vous accueillir dans notre communauté.</p>
        <p>Si vous avez des questions ou besoin d'aide, n'hésitez pas à nous contacter.</p>
        <br/>
        <p>– L’équipe WAP.NET</p>
      </div>
    `,
  };
};