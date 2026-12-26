# User service

A REST API for accounts: sign-up, sign-in, sessions, profiles and password reset. Built with TypeScript, Express 5, Prisma and PostgreSQL.

> **Status:** learning project, not ready for production. See [Limits](#limits).

## What it does

- **Sessions with two tokens.** A 15-minute access token is sent in the `Authorization` header. A 7-day refresh token lives in an HTTP-only cookie.
- **Refresh token rotation.** Refresh tokens are stored in the database and replaced on every use, so an old one is refused.
- **Password reset by email.** A 6-digit code, valid for 10 minutes and 5 attempts. It is stored hashed, and using it signs out every device.
- **Admin blocking.** Only an `ADMIN` can block an account. Blocking cuts its access at once.
- **Rate limits.** Sign-in and password reset are limited per IP address.
- **Login history.** Date, IP address, browser and result of the last 20 attempts on an account.
- **Profiles.** Only a fixed list of fields can be changed, and formats such as phone numbers are checked.
- **Clean deletion.** Deleting an account also removes its profile, tokens and history.

Passwords are hashed with bcrypt.

## Run it

You need Node.js and a PostgreSQL database.

```bash
git clone https://github.com/AaronDAmin/user-service.git
cd user-service
npm install
```

Create a `.env` file:

```ini
DATABASE_URL=postgresql://user:password@localhost:5432/users
ACCESS_TOKEN_SECRET=a-long-random-string
REFRESH_TOKEN_SECRET=another-long-random-string
PORT=4000

# Used to send password reset codes
EMAIL_HOST=smtp.example.com
EMAIL_PORT=587
EMAIL_USER=
EMAIL_PASS=

# Number of reverse proxies in front of the app, so rate limits see the real IP
TRUST_PROXY=0
```

Create the tables, then start the server:

```bash
npx prisma migrate dev
npm run dev
```

The API answers on `http://localhost:4000/api/user`. For a compiled build, use `npm run build`, then `npm start`.

Browsers can only call it from `http://localhost:3000`. To change that, edit the `cors` line in [`src/index.ts`](src/index.ts).

### Create an admin

New accounts have the `USER` role. Promote one directly in the database:

```sql
UPDATE "User" SET role = 'ADMIN' WHERE email = 'ada@example.com';
```

## Try it

```bash
curl -X POST http://localhost:4000/api/user/register \
  -H "Content-Type: application/json" \
  -d '{"email":"ada@example.com","password":"a-good-password","userName":"ada","age":30,"gender":"female"}'
```

Copy the `accessToken` from the answer:

```bash
curl http://localhost:4000/api/user/session -H "Authorization: Bearer <accessToken>"
```

```json
{ "user": { "id": 1, "email": "ada@example.com", "role": "USER" } }
```

## Routes

All paths start with `/api/user`. "Token" means the access token is required. `/refresh-token` and `/logout` use the refresh cookie instead.

| Method | Path | Token | Purpose |
| :-- | :-- | :-: | :-- |
| POST | `/register` | | Create an account and its profile |
| POST | `/login` | | Sign in |
| POST | `/refresh-token` | | Swap the refresh cookie for new tokens |
| POST | `/logout` | | Delete the refresh token and its cookie |
| GET | `/session` | Yes | Current user |
| GET | `/check-session` | | Whether the access token sent is still valid |
| GET | `/profile` | Yes | Read the profile |
| PATCH | `/profile` | Yes | Update the profile |
| DELETE | `/delete` | Yes | Delete the account |
| GET | `/login-history` | Yes | Last 20 sign-in attempts |
| POST | `/reset-password` | | Email a reset code |
| POST | `/reset-password-confirm` | | Set a new password with `email`, `otpCode` and `newPassword` |
| POST | `/block/:id` | Admin | Block an account |
| POST | `/unblock/:id` | Admin | Unblock an account |

## Code layout

```
prisma/schema.prisma   User, Profile, RefreshToken, LoginHistory
src/index.ts           server setup
src/routes/            paths and which ones need a token
src/middlewares/       access token, admin role and rate limits
src/controllers/       what each route does
src/utils/             database client, tokens and email
```

## Limits

- There are no automated tests in the repository.
- Rate limits are kept in memory, so they are not shared between several instances.
- Sign-up tells the caller when an email is already used.
- Error messages are partly in French, partly in English.
