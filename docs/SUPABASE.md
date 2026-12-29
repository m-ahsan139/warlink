# Supabase

Project `warlink`, region Mumbai. The schema is in `supabase/migrations`, the server function in `supabase/functions/access` (deployed with JWT verification off, because it checks the session itself and also publishes the public key).

Set these by hand in the dashboard, under Authentication:
- **URL Configuration**: Site URL `https://warlink-one.vercel.app`, redirect URL `https://warlink-one.vercel.app/auth/callback**`
- **Sign In / Providers, Email**: the built-in mail service only sends a few emails, and only to your own team. Either turn off "Confirm email", or add your own SMTP service. Password recovery always needs SMTP.
