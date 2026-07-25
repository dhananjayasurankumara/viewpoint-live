# Lanka Premier League Live

An HLS live-stream player with adaptive quality, Data Saver mode, viewer presence, and account-protected live chat.

## Run locally

```bash
npm start
```

Open `http://127.0.0.1:8000`.

## Notes

- Chat accounts are stored locally in `users.json`; this file is ignored by Git.
- Chat messages and login sessions are held in memory and reset when the server restarts.
- The HLS provider must permit browser access to the stream.

## Deploy to Vercel

1. Import this GitHub repository into Vercel.
2. Add the Neon integration from the Vercel Marketplace to the project.
3. Confirm that Neon provides the `DATABASE_URL` environment variable.
4. Deploy. Database tables are created automatically on the first API request.
