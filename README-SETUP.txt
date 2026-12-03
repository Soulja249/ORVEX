ORVEX V4 — Store + Supabase backend
====================================

FILES
- index.html: GitHub Pages entry point (same app as ORVEX-v4.html)
- ORVEX-v4.html: named copy of the storefront source
- ORVEX-v4.sql: database schema, RLS policies, storage buckets and functions
- manifest.webmanifest, sw.js, icons: installable PWA shell

SETUP ORDER
1. Create/open your Supabase project.
2. In Supabase > SQL Editor, run ORVEX-v4.sql. Back up any existing database first.
   The script is designed to re-run and replaces ORVEX policies for the listed tables.
3. Sign up for an account through the store after configuring the URL/key below.
4. In ORVEX-v4.html (and index.html), set:
   SUPABASE_URL = "https://YOUR-PROJECT.supabase.co"
   SUPABASE_ANON_KEY = "YOUR_SUPABASE_ANON_PUBLIC_KEY"
   Use only the anon/public key. NEVER place service_role or secret keys in HTML.
5. After signing up, make your account admin in Supabase SQL Editor:
   update public.profiles set role='admin'
   where id=(select id from auth.users where email='YOUR_EMAIL_HERE');
6. In Supabase Authentication URL Configuration, set your GitHub Pages URL as Site URL
   and add it to the allowed redirect URLs.
7. Upload the package contents to the ROOT of a public GitHub repository.
8. Enable GitHub Pages: Settings > Pages > Deploy from a branch > main > /(root).
9. Open the Pages URL, create an account, then use the account page to request developer access.
   Approve developer requests from the admin account. Approved developers can submit apps;
   submitted apps remain pending until an admin approves them.

IMPORTANT LIMITS / SAFETY
- APK storage bucket is capped at 50 MB in this configuration (adjust only if your plan allows).
- APK hash (SHA-256), extension, file size and storage MIME type are checked, but this is NOT
  antivirus or Android package verification. Admins must inspect/test submissions before approval.
- Public APK/media buckets mean approved APK links are publicly downloadable. Never upload private files.
- Download counts are counted once per signed-in user per app per UTC day; anonymous downloads
  are not counted. This reduces trivial counter spam but is not a fraud-proof analytics system.
- PWA installation is supported when hosted over HTTPS. The Android APK wrapper is a separate
  packaging step and is not included in this version.
- The offline service worker caches the app shell only. Supabase sign-in, catalog and downloads
  still need an internet connection.

Before public launch, test signup, email confirmation, password reset, developer request,
admin approval, APK upload, review, download, ratings, and mobile display using test accounts.
