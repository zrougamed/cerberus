# Cerberus documentation site

Source of <https://zrougamed.github.io/cerberus/>. The `cerberus-docs` branch holds only the site and is never merged into `master`. It shares no history with it.

The reference pages are not stored here. The build copies them from `docs/` in the release named in `SOURCE_REF`, so the site always describes a released version. Correct a reference page in `docs/` on `master`; it appears on the site with the next release.

| Path | Holds |
|------|-------|
| `SOURCE_REF` | Release tag the documentation comes from |
| `content/docs/` | Pages that exist only on the site: install, troubleshooting, screenshots |
| `data/nav.toml` | Sidebar order, page titles and descriptions |
| `data/frames.toml`, `data/protocols.toml` | Packet examples and protocol table on the home page |
| `layouts/`, `assets/`, `static/` | Templates, styles, scripts, fonts and images |
| `scripts/sync-docs.py` | Copies the release's documentation into `generated/` |
| `scripts/check-site.py` | Checks internal links, section links and markup in `public/` |

## Preview

Needs Python 3.11 or later, the release tags (`git fetch --tags`) and the Hugo version named in `.github/workflows/pages.yml`.

```sh
python3 scripts/sync-docs.py
hugo server
```

Run the checks that the deployment runs:

```sh
hugo --minify --panicOnWarning && python3 scripts/check-site.py
```

## Publish a release's documentation

1. Set `SOURCE_REF` to the new tag.
2. Run `scripts/sync-docs.py`. It stops when a page was added or removed; update `data/nav.toml` to match.
3. Check the home page, the install page and the screenshots against the release.
4. Push to `cerberus-docs`. The Pages workflow builds, checks and deploys the site.

When a Mermaid diagram changes, the build stops and names the file to redraw. The site has no diagram library.

## Repository settings

A repository admin sets these once:

- Settings, Pages: set the source to GitHub Actions.
- Settings, Environments, `github-pages`: allow deployments from the `cerberus-docs` branch.

## Screenshots

Screenshots show invented data only: private address ranges, `.example` names and made-up MAC addresses. Never publish a capture from a real network.

## Licenses

The site is under the MIT License, like Cerberus. Barlow and IBM Plex Mono are under the SIL Open Font License; the texts are in `static/fonts/`.
