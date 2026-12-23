# log-redactor

Redact personal data and secrets from logs **before** pasting them into
a bug report or chat: emails, IP addresses, phone numbers, and
token-like secrets (`api_key=...`, `sk-...`, `ghp_...`, AWS keys) become
typed placeholders like `[EMAIL]` and `[SECRET]`, with a count report
on stderr. Zero dependencies, fully offline.

## Try it in 1 minute

```bash
git clone https://github.com/kangrian07-wq/log-redactor
cd log-redactor
python3 log_redactor.py examples/app.log
cat app.log | python3 log_redactor.py > app-clean.log
```

## Tests

```bash
python3 -m unittest -v
```
