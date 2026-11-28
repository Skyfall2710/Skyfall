# Correlation rules

The engine in [`correlation.py`](../correlation.py) loads `*.yaml` / `*.yml`
files from this directory and evaluates them against normalized data before the
LLM stage.

## Format

```yaml
version: 1
rules:
  - id: github-twitter
    description: "GitHub and Twitter profiles"
    when:
      all:
        - field: site
          operator: equals
          value: github.com
        - field: site
          operator: equals
          value: twitter.com
    then:
      confidence: medium
      reason: "Cross-platform developer footprint."
```

- `when.all` — every condition must match a distinct value where possible.
- `when.any` — at least one condition must match.
- `field` — `site`, `email`, `ip`, `nick`, `observation`, `input_type`,
  `input_value`.
- `operator` — `equals`/`eq`, `not_equals`, `contains`, `in`, `regex`,
  `exists`.
- `then.confidence` — free-form label (`low`, `medium`, `high`, ...).
- `then.reason` — shown to the LLM as a `[CORRELATION]` observation.

For repeated `site` conditions, matching uses **distinct sites**, so
`github.com` and `twitter.com` are matched as two separate entries.

Rules are optional: if the directory is missing or PyYAML is not installed,
normalization continues without correlations. Set `CORRELATION_ENABLED=0` to
disable the engine.

Add a new `.yaml` file with unique rule ids; no code changes are needed.
