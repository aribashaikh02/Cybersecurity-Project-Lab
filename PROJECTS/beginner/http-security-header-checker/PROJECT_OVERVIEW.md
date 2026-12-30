# HTTP Security Header Checker — Project Overview

## 1. Project objective

The HTTP Security Header Checker is a Python command-line tool that requests a web page and inspects the HTTP response for nine commonly used browser security headers. It reports whether each header is present, missing, or needs review, performs basic value checks for selected headers, and calculates an educational checklist score.

The objective is to make common response-header configuration issues easier to identify and understand. The tool is intended for learning and for basic checks on websites that the operator owns or is authorized to assess.

## 2. Why HTTP security headers matter

A browser receives more than HTML when it requests a web page. The server also sends response headers that can communicate security-related instructions to the browser. Correctly configured headers can reduce exposure to certain browser-side risks, such as unwanted framing, unsafe resource loading, and unnecessary sharing of referrer information.

Headers are one layer of web security. Their presence does not prove that a website is secure, and a header can be present while its policy is too permissive or unsuitable for the application. The results therefore identify items to review; they are not a vulnerability verdict or a complete security assessment.

## 3. The nine headers checked

| Header | Purpose | What this checker does |
|---|---|---|
| `Content-Security-Policy` (CSP) | Restricts the sources from which a browser may load content. | Checks presence. It does not parse or audit CSP directives. |
| `Strict-Transport-Security` (HSTS) | Tells browsers to use HTTPS for future visits after a valid HTTPS response. | Checks only when the final response is HTTPS and verifies that exactly one numeric `max-age` directive is present. |
| `X-Content-Type-Options` | Helps prevent MIME-type sniffing. | Expects `nosniff`. |
| `X-Frame-Options` | Provides older-browser protection against unwanted framing. | Recognizes `DENY` and `SAMEORIGIN`. CSP `frame-ancestors` is more flexible. |
| `Referrer-Policy` | Controls how much referrer information browsers send. | Checks whether at least one recognized policy value is present. It does not emulate every browser parsing detail. |
| `Permissions-Policy` | Controls access to selected browser features, depending on browser support. | Checks presence only; it does not validate individual feature directives. |
| `Cross-Origin-Opener-Policy` (COOP) | Can isolate a browsing context group and reduce some cross-origin interactions. | Checks the response against a set of recognized policy values. |
| `Cross-Origin-Resource-Policy` (CORP) | Controls which origins may load a response as a resource. | Recognizes `same-origin`, `same-site`, and `cross-origin`. |
| `Cross-Origin-Embedder-Policy` (COEP) | Controls whether a document can load cross-origin resources that do not explicitly permit embedding. | Recognizes `unsafe-none`, `require-corp`, and `credentialless`; optional parameters after a semicolon are not treated as part of the policy token. |

## 4. How the tool works

1. **Input:** The operator supplies a URL on the command line.
2. **URL normalization:** The tool trims whitespace, adds HTTPS when no scheme is supplied, and rejects unsupported schemes, missing hostnames, and embedded credentials.
3. **HTTP request:** The tool sends one GET request with a User-Agent, a timeout, and redirect following enabled.
4. **Final response:** It uses the final URL after redirects to determine whether the response was delivered over HTTPS.
5. **Header lookup:** Response header names are normalized to lowercase because HTTP header names are case-insensitive.
6. **Validation:** The tool checks all nine rules. Some checks are presence-only; selected headers also receive basic value validation.
7. **Scoring:** Each eligible header contributes one possible point. Only a header with `PRESENT` status earns a point. `REVIEW`, `MISSING`, and `INFO` do not earn points. HSTS is excluded from the score when the final response is not HTTPS.
8. **Output:** Findings are printed in the terminal and can optionally be saved as JSON.

## 5. Result statuses and score

- **PRESENT:** The header exists and passed the check implemented for it. This does not prove that the policy is strong or appropriate.
- **MISSING:** The header was not present in the final response inspected.
- **REVIEW:** The header exists, but its value failed a basic check or needs human review.
- **INFO:** The result is contextual information rather than a security verdict. For example, HSTS is marked INFO when the final response is HTTP.

The checklist score is an educational summary of these implemented checks. It is not a formal security rating and should not be interpreted as a percentage of overall website security.

## 6. Technologies used

- **Python 3.10+:** Implements URL handling, request processing, validation, reporting, and command-line behavior.
- **Requests:** Sends the HTTP GET request and exposes the response headers and redirect history.
- **unittest:** Runs automated tests for URL handling, header validation, scoring, and redirect-related behavior.
- **unittest.mock:** Replaces network calls with predictable fake responses so tests do not need to contact live websites.
- **JSON:** Provides an optional machine-readable report format.
- **Git and GitHub:** Track changes and support feature-branch development.

## 7. Testing approach

The test suite uses mocked HTTP responses. This keeps tests repeatable and avoids depending on a website's current configuration or internet availability. Tests cover URL normalization, valid and invalid header values, missing headers, score calculation, HSTS behavior over HTTP and HTTPS, and redirect handling.

Run the suite from this project directory:

```powershell
python -m unittest discover -s tests -v
```

## 8. Usage

Install dependencies and run the checker:

```powershell
python -m pip install -r requirements.txt
python header_checker.py https://example.com
python header_checker.py https://example.com --output report.json
```

Only assess websites you own or have explicit permission to test.

## 9. Limitations

- The tool checks response headers from a single GET request; it does not crawl a website.
- It does not test whether an attack is exploitable or inspect application source code.
- CSP and Permissions-Policy are presence checks, not complete policy audits.
- Basic recognition of a header value does not establish that the policy is appropriate for the website.
- Browser support and application behavior can affect the practical impact of a header.
- The checklist score is not a complete website security score.

## 10. Possible future improvements

- Add deeper parsing and policy-specific checks where reliable validation rules can be defined.
- Add clearer severity and remediation guidance without presenting the checklist as a vulnerability scanner.
- Support checking multiple authorized URLs from a file.
- Improve JSON reporting and add structured output for automation.
- Add integration tests against a controlled local test server.

## Responsible use

Use this tool only on systems you own or are explicitly authorized to assess. It sends a normal GET request, follows redirects, and uses a request timeout. Review generated reports before sharing them because they contain the target URL and response details.
