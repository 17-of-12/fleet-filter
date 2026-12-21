# CVE-2026-154269 PoC

Unauthenticated JSON:API access-control proof for Drupal core
(SA-CORE-2026-020, 16 December 2026).

The vendor advisory says the JSON:API module does not sufficiently check access
to restricted data and values. Affected Drupal core versions with JSON:API
enabled: `<10.6.24`, `>=11.0.0 <11.4.15`, `>=11.5.0 <11.5.1`, and
`>=12.0.0 <12.0.1`. Fixed versions: 10.6.24, 11.4.15, 11.5.1, and 12.0.1.

Advisory: https://www.drupal.org/sa-core-2026-020

## Checks

- `--value`: a collection filter on a property of a multi-value referenced
  entity can match an inaccessible entity (for example, an unpublished taxonomy
  term) when the same resource also references an accessible entity. The script
  confirms the match by filtering on the inaccessible entity's UUID.
- `--omitted`: collection responses may include `meta.omitted` links that
  disclose identifiers of resources the user cannot view.

## Usage

```
python3 poc.py <base-url> --value <restricted-value>
python3 poc.py <base-url> --omitted
python3 poc.py <base-url> --value <restricted-value> --omitted
python3 poc.py <base-url> --value <restricted-value> --jsonapi-path /api
```

`<base-url>` is the Drupal site root. The script checks `/jsonapi` and `/api`
(the JSON:API Extras `path_prefix` setting) for the JSON:API entrypoint; use
`--jsonapi-path` for another prefix.

Options:

- `--jsonapi-path` JSON:API base path (default: auto-detect `/jsonapi`, `/api`).
- `--resource` collection resource path or type (default `node/article`).
- `--relationship` multi-value entity reference field (default `field_tags`).
- `--property` property of the referenced entity (default `name`).
- `--value` candidate restricted value for the filter oracle; repeatable.
- `--omitted` run the `meta.omitted` disclosure check.
- `--timeout` network timeout in seconds, greater than 0 (default 10).
- `--insecure` do not verify TLS certificates.

Python 3.9 or later, standard library only. The script sends anonymous GET
requests only, follows no redirects, and writes nothing to the target.

Exit codes:

- `0` filter bypass or omitted-resource disclosure observed;
- `1` checks completed, neither behaviour demonstrated;
- `2` target or endpoint could not be fully assessed.

## Notes

- The filter oracle needs a candidate name of an inaccessible referenced entity
  and a resource whose multi-value reference also holds an accessible entity.
- `--value` tests supplied candidates; it does not enumerate values.
- On fixed builds `meta.omitted` is absent unless `jsonapi.debug` is enabled.
- A result reflects observed behaviour, not the installed Drupal version.
- Pagination is not followed; only the first 50 collection results are checked.

For authorised testing only.
