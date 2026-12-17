# XSS Scanner

A Python 3 tool that tests web pages for reflected Cross-Site Scripting (XSS) vulnerabilities. Tests both URL parameters and HTML forms using a set of common payloads. Can optionally crawl the target site and test every discovered page.

## Requirements

```bash
pip install -r requirements.txt
```

## Usage

```bash
# Scan a single URL
python3 xss_scanner.py -u http://example.com/search?q=test

# Scan and crawl the whole site
python3 xss_scanner.py -u http://example.com --crawl

# Crawl with custom depth and save results
python3 xss_scanner.py -u http://example.com --crawl --depth 3 -o results.txt
```

| Argument | Description |
|---|---|
| `-u`, `--url` | Target URL |
| `--crawl` | Crawl the site and test all discovered pages |
| `--depth` | Crawl depth (default: `2`) |
| `-o`, `--output` | Save results to a file |
| `--timeout` | Request timeout in seconds (default: `10`) |

## How it works

1. Fetches the page and extracts all HTML forms and URL parameters
2. Injects each XSS payload into every input field and parameter
3. Checks if the payload is reflected back in the response
4. Reports any confirmed reflections as potential vulnerabilities

## Example output

```
[*] Testing: http://testphp.vulnweb.com/search.php?test=query
  [!] VULNERABLE (GET param): test
      Payload : <script>alert(1)</script>
      URL     : http://testphp.vulnweb.com/search.php?test=<script>alert(1)</script>
```

## Notes

- Only detects **reflected** XSS — not stored or DOM-based
- Use only on sites you own or have permission to test
