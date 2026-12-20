# 🕷️ XSS Scanner

A **Python 3** security tool that tests web pages for **reflected Cross-Site Scripting (XSS)** vulnerabilities by injecting XSS payloads into both URL query parameters and HTML forms, with optional site crawling.

## ✨ What It Does

* **Tests URL Parameters & Forms:** Injects a set of common XSS payloads into existing query parameters and HTML form inputs.

* **Optional Site Crawling:** Discovers linked pages across the target site (`--crawl`) and tests every collected page up to a configurable depth.

* **Reflection Detection:** Checks whether injected payloads are reflected back in HTTP responses and flags potential vulnerabilities.

* **Result Exporting:** Saves findings to an output file (`-o`) for reporting or manual verification.

## 🛠️ Requirements

* **🐍 Python:** Python 3

* **📦 Dependencies:** Install required packages from `requirements.txt`

```bash
pip install -r requirements.txt
```

## 🚀 Usage

Scan a single URL, crawl the full site, or customize crawl depth and save results:

```bash
# Scan a single URL
python3 xss_scanner.py -u http://example.com/search?q=test

# Scan and crawl the whole site
python3 xss_scanner.py -u http://example.com --crawl

# Crawl with custom depth and save results
python3 xss_scanner.py -u http://example.com --crawl --depth 3 -o results.txt
```

| Flag | Option | Description |
| :--- | :--- | :--- |
| 🌐 `-u` | `--url` | Target URL to test |
| 🕷️ `--crawl` | `--crawl` | Crawl the site and test all discovered pages |
| 📏 `--depth` | `--depth` | Crawl depth (default: `2`) |
| 💾 `-o` | `--output` | Save results to a file |
| ⏱️ `--timeout` | `--timeout` | Request timeout in seconds (default: `10`) |

## ⚙️ How It Works

1. **📥 Extract Inputs:** Fetches the target page and parses all HTML forms and URL query parameters.
2. **💉 Inject Payloads:** Sends test requests with XSS payloads inserted into each input field and parameter.
3. **🔍 Detect Reflections:** Inspects the response body to see if the injected payload appears unescaped or reflected.
4. **🚨 Report Findings:** Prints confirmed reflections as potential vulnerabilities and writes them to `-o` if specified.

## 🖥️ Example Output

```text
[*] Testing: http://testphp.vulnweb.com/search.php?test=query
  [!] VULNERABLE (GET param): test
      Payload : <script>alert(1)</script>
      URL     : http://testphp.vulnweb.com/search.php?test=<script>alert(1)</script>
```

## 📝 Notes

* 🎯 **Scope Limitation:** Only detects **reflected** XSS—not stored or DOM-based XSS.
* 🔒 **Authorized Testing Only:** Use only on websites and applications you own or have explicit permission to test.