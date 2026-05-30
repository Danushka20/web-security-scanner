# Web Security Scanner

Educational web application security scanner for apps you own or have permission to assess.

## What it checks

- URL crawling within the same origin
- Common security headers
- Reflected XSS indicators in query parameters and form fields
- Error-based SQL injection indicators in query parameters and form fields
- JSON and HTML report generation

## Project Layout

```text
web-security-scanner/
├── scanner/
│   ├── headers.py
│   ├── xss.py
│   ├── sqli.py
│   ├── crawler.py
│   ├── http_client.py
│   ├── models.py
│   └── report_generator.py
├── reports/
├── app.py
├── main.py
├── requirements.txt
└── README.md
```

## Run

Run this in a terminal or shell, not inside the Python REPL:

```bash
python main.py http://127.0.0.1:8000
```

Optional flags:

- `--max-depth 2` to control crawl depth
- `--max-pages 25` to cap the crawl
- `--timeout 10` to tune request timeouts
- `--output-dir reports` to change report output
- `--include-post-forms` to probe POST forms on systems you control

## Notes

- The scanner stays on the same origin and does not follow external links.
- POST form probing is disabled by default to reduce accidental side effects.
- HTTPS certificates are verified by the Python standard library `urllib` client.
- The generated HTML report can be opened locally as a lightweight dashboard.
