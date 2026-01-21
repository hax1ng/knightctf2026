# WaF Challenge Analysis Report

**Challenge:** WaF (500 Points)
**Author:** badhacker0x1
**Target:** http://45.56.66.96:7789/
**Objective:** Read `/flag.txt`
**Last Updated:** 2026-01-20 19:15 UTC

---

## Executive Summary

This challenge involves bypassing a Web Application Firewall (WAF) that protects a Flask application. **THREE** major vulnerabilities have been identified:

1. **WAF Bypass via `/static;/` route** - The semicolon path parameter bypasses WAF and reaches a SECOND filename check
2. **Format String Parameter Injection** - Parameters with braces like `{a}` are accepted and control template rendering
3. **Recursive Format String Chaining** - Format strings resolve recursively, allowing `..` to be constructed from single dots

**Critical Finding:** `/static;/` (with semicolon) bypasses the WAF and triggers a different error message ("No no not like that :(") from the filename check, proving we reach the file reading code. However, this check ALSO blocks `..` and `%`, preventing direct path traversal.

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

### 1. WAF Bypass via `/static;/` Route (CRITICAL FINDING)

**Status:** CONFIRMED - Reaches secondary filename check

**Evidence:**
```bash
# Normal path - WAF blocks
GET /../flag.txt HTTP/1.0
→ "No no esb valo na! :("

# /static/ (no semicolon) - Flask static handler
GET /static/../flag.txt HTTP/1.0
→ 404 NOT FOUND (safe_join prevents traversal)

# /static;/ (WITH semicolon) - BYPASSES WAF, reaches filename check!
GET /static;/../flag.txt HTTP/1.0
→ "No no not like that :(" ← DIFFERENT ERROR! Proves we reached file reading code

# Without traversal - file not found
GET /static;/flag.txt HTTP/1.0
→ "Something wrong!!" ← File doesn't exist in that location
```

**Key Insight:** The semicolon (`;`) creates a path parameter that bypasses the WAF but triggers a custom file handler with its OWN filename validation: `if ".." in filename or "%" in filename`

**Limitation:** The secondary filename check also blocks `..` and `%`, preventing path traversal even after WAF bypass.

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

### 3. Recursive Format String Chaining (CRITICAL)

**Status:** CONFIRMED - Can construct `..` from individual dots!

**Evidence:**
```bash
# Single chain resolution
GET /?{a}={x}&{x}=VALUE HTTP/1.0
→ a="VALUE"   # {a} resolves to {x}, {x} resolves to VALUE

# Double chain resolution
GET /?{a}={x}&{x}={y}&{y}=FINAL HTTP/1.0
→ a="FINAL"   # {a} → {x} → {y} → FINAL

# CONSTRUCTING ".." FROM PIECES!
GET /?{a}={d}{d}&{d}=. HTTP/1.0
→ a=".."      # {a} = {d}{d} = .. (TWO DOTS!)

# CONSTRUCTING "../flag.txt"
GET /?{a}={d}{d}/flag.txt&{d}=. HTTP/1.0
→ a="../flag.txt"
```

**Key Insight:** Format strings resolve recursively multiple times until all placeholders are resolved. This allows constructing `..` without any single parameter value containing the literal `..` characters!

**Limitation:** This only works on the INDEX page - format strings are NOT resolved in the `/static;/` path.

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

## Attack Path Analysis

### What We Know
1. **WAF bypass exists**: `/static;/` bypasses the first layer of defense
2. **Filename check exists**: Second layer checks `".." in filename or "%" in filename`
3. **Format chains work**: Can construct `..` recursively on INDEX page
4. **Paths don't use format**: Format strings in `/static;/` path are NOT expanded

### The Missing Link
The solution must combine format string chaining with file reading. Possibilities:
1. Format strings are processed AFTER the filename check somewhere
2. There's a mechanism to make the index page read files
3. The `{filename}` parameter controls file reading through some undiscovered mechanism
4. The `@app.after_request` hint indicates response processing that uses format strings

### Techniques Tested Without Success
| Technique | Result |
|-----------|--------|
| Format in `/static;/` path | Not expanded, treated literally |
| `{filename}` parameter | Accepted but doesn't control file reading |
| POST/cookies/headers | Don't affect filename |
| Null bytes, Unicode dots | Either blocked or not normalized |
| `/proc/self/root` path | File not found |
| HTML attribute injection | Works but doesn't trigger file read |
| Double/triple URL encoding | `%` detected in decoded result |
| Unicode dots (fullwidth, ideographic) | Pass check but don't work as traversal |
| Semicolon variations | `/static;/../` blocked, `.;.` passes but doesn't traverse |
| Matrix parameters | `/static;a=.;b=.` passes check but doesn't concatenate |
| Format strings in cookies/headers | Not processed for file reading |
| Absolute paths (/flag.txt, /app/flag.txt) | File not found |
| HTML attribute `filename=` injection | Value displayed but not used for file read |

### Active Hypotheses

1. **Format processing happens after filename check**: The check might occur on raw format string, then format is applied before file read - *Need to find the endpoint where this order applies*
2. **Response body is format-processed by after_request**: If after_request extracts filename from response and checks BEFORE resolving format strings, we can inject `{d}{d}/flag.txt` (passes check), which then resolves to `../flag.txt`
3. **Hidden endpoint or parameter**: There may be another mechanism that combines format strings with file reading

### Key Discovery: HTML Attribute Injection
We can inject arbitrary attributes into the HTML:
```
GET /?{a}=test%22%20filename=%22{x}{x}/flag.txt
→ <input a="test" filename="{x}{x}/flag.txt" ...>
```
The format strings in the injected attribute ARE resolved if we provide values. The question is whether after_request extracts and uses this filename.

### Invalidated Hypotheses

1. ~~Direct path traversal~~ - WAF blocks all `..` and `%`
2. ~~Jinja2 SSTI~~ - Template uses `.format()`, not Jinja2
3. ~~`/static/` (no semicolon) file read~~ - safe_join prevents traversal
4. ~~Regular param keys~~ - All non-brace keys return "Invalid key"
5. ~~Format strings in path~~ - Not expanded in URL path portion
6. ~~`/proc/self/root` symlink~~ - Path doesn't exist or isn't accessible

---

## Next Steps (Prioritized)

### High Priority

1. **Explore `{filename}` parameter more**
   - Test if it can override the served file when combined with specific endpoints
   - Try `/{filename}` in URL path itself

2. **Test format string with file operations**
   - Check if any Flask/Python objects are accessible via format specifiers
   - Try `{a.__class__}`, `{a.__init__}`, etc.

3. **Investigate `/huraaaaa.html` endpoint**
   - May require specific parameters to work
   - Could be a different code path with different vulnerabilities

### Medium Priority

4. **Look for other template files**
   - Files that might have `{filename}` placeholder
   - Accessible via direct path

5. **Test case sensitivity variations**
   - `/STATIC/` vs `/static/` (already tested - only lowercase works)
   - `/FLAG.txt` vs `/flag.txt`

6. **Time-based analysis**
   - Check if valid file paths cause different timing than invalid ones

### Low Priority

7. **Brute force template placeholders**
   - Try `{0}`, `{1}`, `{name}`, `{file}`, etc.

8. **Cookie/Header injection**
   - Check if filename can come from cookies or headers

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

## Session 2 Deep Testing (2026-01-20)

### Additional Techniques Tested

| Technique | Result |
|-----------|--------|
| HTML attribute injection with `filename=` | Value inserted but not used for file reading |
| Deferred format resolution (`{{b}}{{b}}`) | Becomes `{.}{.}` when `{b}=.`, stays `{{b}}{{b}}` otherwise |
| Cookie/header-based format values | Not processed |
| Matrix parameters in semicolon URL | Passes check but doesn't concatenate for traversal |
| HTTP pipelining | Timed out |
| SSRF/file:// protocol | Just displayed in HTML |
| Built-in format variables (`{self}`, `{request}`, etc.) | Not pre-defined |

### Format String Behavior Analysis

The custom format processor:
1. Replaces `{name}` with value from query params if `{name}` is a key
2. Processes recursively: `{a}={b}&{b}=value` → `a=value`
3. Does NOT use standard Python escape sequences (`{{` → `{`)
4. Instead: `{{x}}` with `{x}=value` → `{value}` (inner replacement happens)
5. `{{x}}` without `{x}` → `{{x}}` (stays literal)

### Critical Path Analysis

**The Theoretical Solution:**
1. Pass filename with format placeholders: `{d}{d}/flag.txt`
2. Check sees: `".." in "{d}{d}/flag.txt"` → False (PASS!)
3. Format resolution: `{d}{d}/flag.txt` → `../flag.txt`
4. File read: `../flag.txt` → FLAG

**The Problem:**
- On index page: Format resolution happens FIRST, then check would see `../flag.txt` → BLOCKED
- On `/static;/`: Format strings are NOT processed at all

**The Missing Piece:**
Need to find a code path where:
- Check happens BEFORE format resolution
- File read happens AFTER format resolution

### Remaining Hypotheses

1. **Different query param namespace**: After_request might read format values from a different source (headers, cookies, config) than the first format pass
2. **Time-based/race condition**: There might be a timing window where format resolution happens after check
3. **Hidden endpoint**: Another endpoint might have the correct order of operations
4. **Server-side includes**: Response processing might include files based on patterns we haven't found

---

*Report generated during KnightCTF 2026 web challenge analysis*
