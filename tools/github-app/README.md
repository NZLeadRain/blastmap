# Blastmap GitHub App

`manifest.json` is the app's registration: what GitHub creates when the app is registered with
the [manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest).

- **Permissions:** Contents read and write (GitHub adds Metadata read). Nothing else.
- **Where it can act:** only the repositories a user selects when they install it.
- **Webhooks:** off. The app never runs on its own; it acts only through a signed-in user's token.
- **Sign-in:** user access tokens with PKCE, expiring after 8 hours. The code-for-token exchange
  needs the client secret, so it runs in the Worker (`worker/index.js`), which keeps nothing.
- **Callback URLs:** production, the `github` branch preview, and `wrangler dev` at http://localhost:8787 (use localhost: wrangler dev rewrites a 127.0.0.1 Origin to the production host).

After registering, put the client ID in `wrangler.jsonc` (`vars` and `previews.vars`) and the
client secret in the Worker's secrets (`GITHUB_CLIENT_SECRET`).
