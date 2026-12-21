# Blastmap GitHub App

Registered as **BlastmapApp** (https://github.com/apps/blastmapapp), owned by the `carrnetnz`
organisation. App ID 6323761, client ID `Iv23lizwMvuWBGPPGD7z`.

`manifest.json` is the app's registration: what GitHub creates when the app is registered with
the [manifest flow](https://docs.github.com/en/apps/sharing-github-apps/registering-a-github-app-from-a-manifest).

- **Permissions:** Contents read and write (GitHub adds Metadata read). Nothing else.
- **Where it can act:** only the repositories a user selects when they install it.
- **Webhooks:** off. The app never runs on its own; it acts only through a signed-in user's token.
- **Sign-in:** user access tokens with PKCE, expiring after 8 hours. The code-for-token exchange
  needs the client secret, so it runs in the Worker (`worker/index.js`), which keeps nothing.
- **Callback URLs:** production, the `github` branch preview, and `wrangler dev` at http://localhost:8787 (use localhost: wrangler dev rewrites a 127.0.0.1 Origin to the production host).

The client ID is in `wrangler.jsonc` (`vars` and `previews.vars`) ; the
client secret is a Worker secret (`GITHUB_CLIENT_SECRET`). The app's private key was not kept:
sign-in does not use it.
