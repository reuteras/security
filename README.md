# security-reports

<img src="assets/logo.png" alt="security-reports icon" width="96">

Public reports on vulnerabilities and supply chain incidents: what happened, how
it works, which versions are affected, and whether my own systems are.

- Reports are in `reports/<year>/<name or CVE>.md`. The file is named after the
  CVE when there is one, otherwise it has a short name.
- Every report links its sources, and says what I checked myself and what I
  did not.
- Every report has a "Change log" section with dated entries, newest first. It
  covers new information, changed statuses and corrections, and corrections are
  marked. When a status is overwritten, the old one is kept in the change log or a
  status history.
- Each report has an issue that tracks the remaining work. It is closed when
  every system is cleared or fixed.
- Host names, addresses and other details of my systems are left out.

## Reports

| Date       | Report                                               | My systems                                    | Issue             |
|------------|------------------------------------------------------|-----------------------------------------------|-------------------|
| 2026-12-24 | [CVE-2026-159651: anacron backdoor](reports/2026/CVE-2026-159651.md) | No affected system known                      | [#1](https://github.com/reuteras/security-reports/issues/1) |

## Development

Changes go through pull requests. The checks run as pre-commit hooks and in CI:

```sh
pre-commit install
pre-commit run --all-files
```

## License

[MIT](LICENSE)
