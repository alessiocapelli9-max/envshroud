# Publishing & Maintainer Setup

Everything in `envshroud` is wired for automated CI, weekly security scans, Dependabot updates, and tag-triggered npm releases.

## One-time setup (2 minutes)

### 1. Enable automatic npm publishing
1. Create or log into your npm account at https://www.npmjs.com/.
2. Create a granular access token with **Read and write** permission for `envshroud`.
3. In GitHub: **Settings → Secrets and variables → Actions → New repository secret**
   - Name: `NPM_TOKEN`
   - Value: your npm token
4. From then on, pushing any tag matching `package.json` (for example `v0.3.1`) automatically runs tests, self-scans the repo, and publishes to npm with provenance (`--provenance`).

### 2. List the GitHub Action on the Marketplace (optional)
1. Open **Releases → Edit** on the latest release (`v0.3.1` or newer).
2. Check **Publish this Action to the GitHub Marketplace**.
3. Pick categories (e.g., **Security** and **Continuous Integration**) and save.

### 3. Share once when ready
- Post on Show HN / `r/node` / `r/ClaudeCode` with a link to the npm package and a short `node examples/demo.js` output sample.
- Keep `good first issue` tickets clearly scoped so outside contributors can send clean PRs.
