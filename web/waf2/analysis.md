# WaF Challenge Analysis Report

**Challenge:** WaF (500 Points)
**Author:** badhacker0x1
**Target:** http://45.56.66.96:7789/
**Objective:** Read `/flag.txt`
**Last Updated:** 2026-01-20 17:55 UTC

---

## Executive Summary

This challenge involves bypassing a Web Application Firewall (WAF) that protects a Flask application. Two major vulnerabilities have been identified:

1. **WAF Bypass via `/static/` route** - The WAF doesn't check paths starting with `/static/`
2. **Format String Parameter Injection** - Parameters with braces like `{a}` are accepted and control template rendering

However, neither vulnerability alone is sufficient to read `/flag.txt` due to Flask's `safe_join()` protection on the static route.

---

## Server Information

| Property | Value |
|----------|-------|
| Framework | Flask/Werkzeug 2.0.3 |
| Python Version | 3.10.8 |
| HTTP Version | 1.0 |
| Server Stability | Intermittent (frequent timeouts, crashes with certain inputs) |

---

## Confirmed Vulnerabilities

### 1. WAF Bypass via `/static/` Route

**Status:** CONFIRMED but not exploitable

**Evidence:**
```bash
# Normal path - WAF blocks
GET /../flag.txt HTTP/1.0
→ "No no esb valo na! :("

# Static path - WAF bypassed
GET /static/../flag.txt HTTP/1.0
→ 404 NOT FOUND (no WAF block!)
```

**Limitation:** Flask's static file handler uses `safe_join()` which prevents path traversal even after bypassing the WAF.

### 2. Format String Parameter Injection

**Status:** CONFIRMED - Parameter `{a}` controls template rendering

**Evidence:**
```bash
GET /?{a}=INJECTED HTTP/1.0
→ <input a="INJECTED" type="text" required>

# The {a} placeholder in template was replaced with our value!
```

**Discovery:**
- Parameters wrapped in braces `{...}` are VALID keys (bypass "Invalid key" check)
- The template uses Python's `.format()` with placeholder `{a}`
- Only `{a}` has a corresponding placeholder in the HTML template
- Other brace-wrapped keys (`{b}`, `{filename}`, etc.) are accepted but have no effect

---

## WAF Filtering Rules

### What Triggers WAF Block

| Pattern | Error Message | Location |
|---------|---------------|----------|
| `..` in path | "No no esb valo na! :(" | Path anywhere |
| `%` in decoded path | "No no esb valo na! :(" | Path after decoding |
| `...` (three dots) | Empty response (crashes server) | Path |
| Unwrapped param key | "Invalid key: X" | Query parameter key |

### What Bypasses WAF

| Pattern | Result |
|---------|--------|
| `/static/` prefix | 404 instead of WAF block (but safe_join prevents traversal) |
| `{...}` wrapped keys | Accepted as valid parameter keys |
| `./` (single dot) | Allowed, stays in same directory |
| URL-encoded `{a}` (`%7Ba%7D`) | Works for parameter injection |

---

## Techniques Attempted

### Path Traversal Attempts (All Failed)

| Technique | Example | Result |
|-----------|---------|--------|
| Direct traversal | `/../flag.txt` | WAF blocked |
| URL encoding | `/%2e%2e/flag.txt` | Decoded to `..`, blocked |
| Double encoding | `/%252e%252e/flag.txt` | Decoded, `%` detected, blocked |
| Unicode dots | `/。。/flag.txt` | Not normalized, file not found |
| Overlong UTF-8 | `/%c0%af%c0%af/flag.txt` | Decoded to `..`, blocked |
| Backslashes | `/..\\flag.txt` | Contains `..`, blocked |
| Double slashes | `//flag.txt` | Normalized by Flask |
| Static bypass | `/static/../../../flag.txt` | WAF bypassed, but safe_join prevents traversal |

### Parameter Injection Attempts

| Technique | Example | Result |
|-----------|---------|--------|
| Regular key | `?filename=test` | "Invalid key: filename" |
| Dunder key | `?__class__=test` | "Invalid key: __class__" |
| Brace-wrapped | `?{a}=test` | **SUCCESS** - injected into template |
| Jinja2 syntax | `?{a}={{7*7}}` | Not evaluated (single-pass format) |
| Format escape | `?{a}=}{0}` | Inserted as-is, no second pass |

---

## HTML Template Analysis

```html
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Bee</title>
</head>
<body>
  <p>Input your name:</p>
  <form action="/huraaaaa.html" method="GET">
    <input a="{a}" type="text" required>
    <button type="submit">Submit</button>
  </form>

  <!-- @app.after_request
    def index(filename: str = "index.html"):
    if ".." in filename or "%" in filename:
        return "No no not like that :("
    -->
</body>
</html>
```

### Key Observations:
1. Form input has NO `name` attribute - submissions send no data
2. `a="{a}"` is Python `.format()` placeholder
3. Code comment shows different error message than actual WAF ("No no not like that" vs "No no esb valo na")
4. The decorator `@app.after_request` is unusual for a route handler - may be misleading

---

## Endpoint Behavior

| Endpoint | Method | Behavior |
|----------|--------|----------|
| `/` | GET | Returns index.html with `{a}` placeholder |
| `/index.html` | GET | Same as root |
| `/static/...` | GET | Flask static handler (bypasses WAF, safe_join active) |
| `/huraaaaa.html` | GET | Returns "Something wrong!!" |
| `/nonexistent` | GET | Returns "Something wrong!!" |
| `/?{a}=value` | GET | Template injection - `{a}` replaced with value |

---

## Server Stability Issues

- **Crashes with `/...`** (three dots in path)
- **Crashes with malformed Host headers**
- **Frequent timeouts** on some requests
- **Connection refused** after crash (auto-restarts after ~60s)

---

## Current Hypotheses

### Active Hypotheses

1. **Combine vulnerabilities**: Use format string injection + static bypass together
2. **Hidden template placeholder**: There may be other `{...}` placeholders we haven't discovered
3. **`filename` parameter control**: The code hint mentions `filename` param - maybe accessible via `{filename}`
4. **Double templating**: Some path triggers Jinja2 rendering after format string

### Invalidated Hypotheses

1. ~~Direct path traversal~~ - WAF blocks all `..` and `%`
2. ~~Jinja2 SSTI~~ - Template uses `.format()`, not Jinja2
3. ~~`/static/` file read~~ - safe_join prevents traversal
4. ~~Regular param keys~~ - All non-brace keys return "Invalid key"

---

## Additional Techniques Attempted (Session 2)

### Path Encoding Bypasses (All Failed)

| Technique | Example | Result |
|-----------|---------|--------|
| Single dot | `./flag.txt` | File not found (WAF bypassed but no traversal) |
| UTF-8 overlong `.` | `%c0%ae%c0%ae/flag.txt` | File not found (not normalized to `..`) |
| Full-width period | `%EF%BC%8E%EF%BC%8E/flag.txt` | File not found (unicode not normalized) |
| IIS unicode escape | `%u002e%u002e/flag.txt` | WAF blocked (contains `..`) |
| Proc filesystem | `/proc/self/root/flag.txt` | File not found |
| Absolute path | `//flag.txt` | File not found |

### Format String Exploitation (All Failed)

| Technique | Example | Result |
|-----------|---------|--------|
| Attribute access | `{a.__class__}=x` | Not a valid placeholder |
| Globals access | `{a.__init__.__globals__}=x` | Not a valid placeholder |
| Jinja2 SSTI | `{a}={{7*7}}` | Appears literally as `a="{{7*7}}"` |
| Double formatting | `{a}={0}` | Appears literally, no second pass |
| Request object | `{request}=x` | Not a valid placeholder |
| Filename injection | `{filename}=/flag.txt` | No effect on file loading |

### HTTP Method & Header Attacks (All Failed)

| Technique | Example | Result |
|-----------|---------|--------|
| POST method | POST with `{a}=test` | Empty/timeout |
| HEAD request | HEAD `/../flag.txt` | Timeout |
| X-Original-URL header | Path traversal in header | Normal page returned |
| X-Rewrite-URL header | `/flag.txt` in header | Normal page returned |
| Host header manipulation | Host: `../flag.txt` | Normal page returned |

### Alternative Path Access (All Failed)

| Path | Result |
|------|--------|
| `/file/flag.txt` | Timeout |
| `/read/flag.txt` | File not found |
| `/view/flag.txt` | File not found |
| `/api/` | File not found |
| `/admin/` | File not found |
| `/debug/` | File not found |
| `/console` | File not found (no Werkzeug debug) |
| `/app.py` | Timeout |

### Web Research Findings

- **CVE-2024-49766**: Werkzeug path traversal via UNC paths - Windows only, not applicable
- **Flask SSTI techniques**: Require Jinja2 rendering, not `.format()` method
- **Format string vulnerabilities**: Require control over FORMAT SPECIFIER, not just VALUE

---

## Confirmed Behavior Summary

### What We Know for Certain

1. **Format string is Python's `.format()` method**, NOT Jinja2 SSTI
2. **Template only has `{a}` placeholder** - no other format specifiers
3. **We control VALUES, not format specifiers** - limits exploitation
4. **WAF checks happen on URL path** - format string values aren't filtered
5. **`/static/` route bypasses WAF** - but safe_join still blocks traversal
6. **No secondary template processing** - injected `{...}` appear literally

### Unsolved Questions

1. Why does `/huraaaaa.html` exist in form action but return "Something wrong!!"?
2. Is there a way to make `filename` parameter come from query string?
3. Can the crash behavior with `...` be exploited?
4. Is there a hidden endpoint or template we haven't found?

---

## Next Steps (Prioritized)

### Remaining Approaches to Try

1. **Analyze server timing differences**
   - Compare response times for valid vs invalid paths
   - Look for blind file existence detection

2. **Fuzz for hidden endpoints**
   - Wordlist scan for undiscovered routes
   - Check for common API patterns

3. **Race condition exploitation**
   - Multiple simultaneous requests
   - Exploit server restart after `...` crash

4. **Cookie/Session manipulation**
   - Check if any cookies are set
   - Test for session-based file access

5. **DNS rebinding or SSRF**
   - Check if any input triggers server-side requests

---

## Files Created During Analysis

- `/home/kali/knightctf2026/web/analysis.md` - This report
- `/home/kali/knightctf2026/web/test_static.sh` - Static route traversal tests
- `/home/kali/knightctf2026/web/test_prefixes.sh` - Route prefix tests
- `/home/kali/knightctf2026/web/test_deep_traversal.sh` - Deep traversal tests
- `/home/kali/knightctf2026/web/test_*.sh` - Various test scripts

---

## Commands Reference

```bash
# Basic page access
curl -s "http://45.56.66.96:7789/"

# Parameter injection (use nc for raw requests)
printf 'GET /?%%7Ba%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | nc 45.56.66.96 7789

# Static route WAF bypass test
printf 'GET /static/../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | nc 45.56.66.96 7789
```

---

*Report generated during KnightCTF 2026 web challenge analysis*
