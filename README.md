# Blastmap

Blastmap (alpha): a browser-based network segmentation designer. Place zones in trust tiers, put
firewalls between them and draw flows. It checks the design against segmentation rules, traces
attack paths, and exports a PDF. Designs can be saved to a repository in your own GitHub account.
No build step.

Alpha software: features, rules and the saved format may still change.

The product name lives in one place, `brand.js`.

## Run it

    npm run serve        # http://127.0.0.1:8000/  (serves public/)
    npx wrangler dev     # http://localhost:8787/  the Worker too: _headers, _redirects and GitHub sign-in

GitHub sign-in needs the app's client secret locally: put `GITHUB_CLIENT_SECRET=...` in `.dev.vars`
(git ignores it). Use `localhost`, not `127.0.0.1`: it is the address registered with the GitHub App.

## Files

| File | What it is |
|---|---|
| `public/` | Everything that is deployed. The files below live here unless noted |
| `index.html` | App page |
| `brand.js` | Product name and release stage |
| `theme.js` | Applies the saved light/dark choice before first paint |
| `tokens.css` | Colours and design tokens, shared with the docs |
| `styles.css` | App styles |
| `engine.js` | Data model, traffic catalogue, design rules and the checker. No DOM; runs in the browser and in Node |
| `app.js` | Canvas, panels, editing, export and PDF |
| `github.js` | GitHub sign-in (PKCE) and reading and writing designs through the GitHub API. No UI |
| `github-ui.js` | The GitHub panel |
| `fonts/` | Self-hosted Inter and JetBrains Mono (OFL) |
| `public/docs/` | User guide. The rule reference, cross-reference and traffic tables are generated from `engine.js` |
| `public/_headers`, `public/_redirects` | Security headers and redirects, applied by Cloudflare |
| `wrangler.jsonc` (repo root) | Cloudflare Worker config: serves `public/` and runs `worker/` for `/api/*` |
| `worker/index.js` (repo root) | Completes GitHub sign-in: exchanges the code for a token with the app's client secret. Stores nothing |
| `tools/github-app/` (repo root) | The GitHub App's registration manifest |
| `.github/workflows/ci.yml` | Tests on every push and pull request (deploys are done by Workers Builds) |
| `tests/` (repo root) | Rule tests, fixtures and a headless-browser harness |

## Security

Both pages set a Content Security Policy: scripts, styles and fonts come only from the site itself,
with no inline scripts, and the app can connect only to the site and `api.github.com`. Designs are
stored in the browser (`localStorage`) and leave it only when you export them or save them to GitHub.

GitHub storage uses a GitHub App (BlastmapApp, owned by `carrnetnz`) whose only permission is
Contents read and write on the repositories each user selects. Sign-in uses PKCE; the Worker adds the
client secret to the code exchange and keeps nothing. The browser calls the GitHub API directly, so
designs never pass through this site. Tokens live in `sessionStorage` and expire after 8 hours.

## Deploying

The site is live at https://blastmap.carr.net.nz.

[Cloudflare Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/) builds every
push using `wrangler.jsonc`. A push to `main` uploads a new version, which goes live only when it is
promoted in the Cloudflare dashboard (Deployments). Other branches get a preview at
`<branch>.preview.blastmap.carr.net.nz`; only the `github` branch preview can complete GitHub sign-in.

The Worker secret `GITHUB_CLIENT_SECRET` must be set for production and for previews (Previews Base);
the app's credentials are kept in a secrets store, never in this repository.

`main` is protected: changes arrive through pull requests, which must pass the **Test** and
**Trivy scan** checks in `.github/workflows/ci.yml` (rule and Worker tests, headless-Chrome tests including the GitHub panel against a fake GitHub, and a
Trivy scan for vulnerabilities, secrets and misconfigurations that fails on anything high or critical).
Trivy is pinned to a known-good release and verified by checksum and Sigstore signature before it runs. No Cloudflare
credentials are stored in GitHub. Actions are pinned to commit SHAs; Dependabot proposes updates weekly.

## Tests

    npm test             # rule engine tests (Node 22+)
    UPDATE=1 npm test    # accept intended changes to the golden findings in tests/expected/

`tests/fixtures/` holds the sample design, the current sample with an identity zone, and a coverage
design that triggers every rule. `sample.json` and `coverage.json` are in the old (schema 1) format,
so they also test upgrading saved designs.

`tests/browser.mjs` drives headless Chromium against the dev server and prints the Findings tab:

    node tests/browser.mjs /index.html tests/fixtures/coverage.json [--shot out.png]

`tests/baseline-v1/` records the findings from before the rules were restructured, for reference.

## Changing the rules

Rules are in `RULES` in `engine.js`. Each has an `id` (stored in saved designs when switched off),
a category, a severity, an optional `minSev`, an optional `waive`, an explanation and framework `refs`.
Only add a reference after checking it against the framework text. If you rename or merge a rule,
add the old id to `RENAMED`. If the saved format changes, bump `SCHEMA` and migrate in `norm()`.

## Licence

MIT, see [LICENSE](LICENSE). Bundled fonts (Inter, JetBrains Mono) are under the SIL Open Font
Licence, see `fonts/`.
