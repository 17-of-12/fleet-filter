# The published site

`site/` is the source of https://17-of-12.github.io/fleet-filter/. GitHub Pages serves the `gh-pages`
branch, which is a mirror of this directory - `bin/publish-site.sh` replaces that branch's tree with
this one, so a file deleted here disappears from the site and a file edited on that branch is reverted.

Two reasons it is a branch and not a workflow:

1. The account requires every action to be pinned to a full commit sha, and
   `actions/upload-pages-artifact` calls `actions/upload-artifact` by tag internally, so the official
   Pages workflow cannot run. A branch deploy runs no actions at all.
2. A branch is one fewer moving part for a page that changes a few times a month.

## Files

| file | why it is here |
|---|---|
| `index.html` | the landing page |
| `robots.txt`, `sitemap.xml` | what a crawler reads first |
| `googledac7a575fdbdb68f.html` | Search Console ownership proof. **Do not delete** - removing it un-verifies the property |

## Publishing

```bash
bin/publish-site.sh          # mirrors site/ onto gh-pages
```

Then, if the build does not start on its own:

```bash
curl -X POST -H "Authorization: Bearer $(bin/github-token.py)" \
  -H "Accept: application/vnd.github+json" \
  https://api.github.com/repos/17-of-12/fleet-filter/pages/builds
```
