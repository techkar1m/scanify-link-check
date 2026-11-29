# Scanify Link Check

A GitHub Action that checks every link in your README and docs for malware and phishing, and fails the build when one goes bad.

Domains expire and get bought by scammers. A download link that was fine when you wrote it can point to malware a year later, and your project's README is still sending people there. This Action catches that on every push and on a schedule.

- **No API key, no signup.** It uses Scanify's free basic verdicts.
- **Points at the exact line.** Bad links show up as annotations in the pull request diff.
- **Never blocks you on an outage.** If Scanify can't be reached, the step warns and passes (unless you ask otherwise).
- **No dependencies.** Plain Node, MIT licensed, about 300 lines you can read.

## Quick start

```yaml
# .github/workflows/link-check.yml
name: Link check
on:
  push:
  pull_request:
  schedule:
    - cron: '0 6 * * 1'   # every Monday, to catch links that turn bad later

jobs:
  links:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: techkar1m/scanify-link-check@v1
```

That scans every Markdown, text, reStructuredText, AsciiDoc and HTML file in the repo.

## What you get

A job summary with every flagged link and where it was found:

| Verdict | Link | Found in |
| --- | --- | --- |
| 🔴 Malicious | `https://paypa1-secure-login.example/verify` | `docs/payments.md:14` |
| 🟠 Suspicious | `http://old-mirror.example/download.zip` | `README.md:52` |

An annotation on the line itself, so reviewers see it in the diff, and step outputs you can use in later steps.

## Verdicts

| Verdict | Meaning | Default behaviour |
| --- | --- | --- |
| 🔴 Malicious | Known phishing or malware, or a lookalike of a well-known brand | **Fails the step** |
| 🟠 Suspicious | Risk signals such as no HTTPS, a very new domain or odd redirects | Warning |
| 🟢 Safe | Confirmed clean | Nothing |
| ⚪ No verdict | No threat signal found, but not enough evidence to call it safe | Nothing |
| ⚫ Could not check | The link couldn't be reached or checked | Nothing |

Plain `http://` links are often rated Suspicious only because they lack HTTPS. That's why the default fails only on Malicious. Set `fail-on: suspicious` if you want to be strict.

## Inputs

| Input | Default | Description |
| --- | --- | --- |
| `paths` | `.` | Files or folders to scan, separated by spaces, commas or new lines |
| `extensions` | `md,mdx,markdown,txt,rst,adoc,html,htm` | File extensions to read |
| `ignore` | | Extra folder names to skip. `node_modules`, `.git`, `vendor`, `dist`, `build` and similar are always skipped |
| `skip-hosts` | | Hosts to leave out, such as `github.com shields.io`. Subdomains are skipped too |
| `fail-on` | `malicious` | `malicious`, `suspicious` or `never` (report only) |
| `fail-on-error` | `false` | Fail when Scanify can't be reached |
| `max-links` | `500` | Maximum unique links checked per run |

`localhost`, private IPs, `example.com`, `.test`, `.local` and template placeholders like `https://${HOST}` are skipped automatically.

## Outputs

`checked`, `malicious`, `suspicious`, `safe`, `unrated`, `errors`

```yaml
      - uses: techkar1m/scanify-link-check@v1
        id: links
        with:
          fail-on: never
      - run: echo "Malicious links: ${{ steps.links.outputs.malicious }}"
```

## More examples

Only the docs folder, strict:

```yaml
      - uses: techkar1m/scanify-link-check@v1
        with:
          paths: docs README.md
          fail-on: suspicious
```

Skip hosts you trust to save time on big repos:

```yaml
      - uses: techkar1m/scanify-link-check@v1
        with:
          skip-hosts: github.com githubusercontent.com shields.io npmjs.com
```

## Privacy and limits

The Action sends the links it finds, and nothing else, to [scanify.to](https://scanify.to) for a verdict. No file contents, repository names or tokens leave the runner. Links in a private repo are sent too, so leave out internal hosts with `skip-hosts` if they're sensitive.

The free endpoint checks 20 links per request and allows 20 requests a minute, so the Action spaces its requests and waits out rate limits on its own. A few hundred links take about a minute.

The basic verdict comes from domain age, TLS, redirects, lookalike detection and threat lists. A full report with the individual engine findings is available on [scanify.to](https://scanify.to).

## Run the tests

```bash
npm test
```

## Author

Built and maintained by [Karim Al Anani](https://scanify.to/about), founder of [Scanify](https://scanify.to).

## License

MIT. Built by the maker of [Scanify](https://scanify.to).
