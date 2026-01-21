# WAF Bypass Challenge Analysis Report

**Challenge:** WaF (290 Points)
**Author:** badhacker0x1
**Target:** http://45.56.66.96:7789/
**Objective:** Read `/flag.txt`

---

## 1. Known Facts and Verified Behaviors

### Server Information
| Property | Value |
|----------|-------|
| Server | Werkzeug/2.0.3 |
| Python Version | 3.10.8 |
| HTTP Version | HTTP/1.0 |
| Allowed Methods | GET, HEAD, OPTIONS |

### WAF Rules (from source code comment)
```python
@app.after_request
def index(filename: str = "index.html"):
    if ".." in filename or "%" in filename:
        return "No no not like that :("
```

### Response Patterns
| Response | Meaning |
|----------|---------|
| `No no not like that :(` | WAF triggered - path contains `..` or `%` |
| `Something wrong!!` | WAF passed but file not found/accessible |
| `Invalid key: X` | Invalid query parameter name used |
| HTML content | Successful file read (only `index.html` works) |

### Working Endpoints
- `/` → Returns `index.html` content
- `/index.html` → Returns `index.html` content
- `/.` → Returns `index.html` content (current directory)
- `/./index.html` → Returns `index.html` content

### Non-Working Endpoints (return "Something wrong!!")
- `/flag.txt`
- `/huraaaaa.html` (form action target)
- `/flag`, `/flag.html`, `/FLAG.TXT`
- Any other file path

---

## 2. Observed Artifacts and Evidence

### HTML Template Analysis
```html
<input a="{a}" type="text" required>
```
- Uses single-brace `{a}` syntax (Python `.format()` style, NOT Jinja2 `{{ }}`)
- The `a` attribute is non-standard HTML
- Parameter `a` is NOT accepted on any endpoint ("Invalid key: a")

### Decorator Anomaly
- `@app.after_request` decorator shown, but function signature doesn't match
- Normal `after_request` handlers receive `response` object, not `filename`
- This suggests the comment may be intentionally misleading or incomplete

### Parameter Validation
- The application validates query parameter names
- Only certain keys are accepted (unknown which ones)
- All tested parameters return "Invalid key: X"

---

## 3. Techniques Attempted and Results

### Path Traversal Attempts

| Technique | Payload | Result | Notes |
|-----------|---------|--------|-------|
| Basic traversal | `/../flag.txt` | WAF blocked | Contains `..` |
| URL encoding | `/%2e%2e/flag.txt` | WAF blocked | Contains `%` |
| Double encoding | `/%252e%252e/` | WAF blocked | Contains `%` |
| Backslash | `/\..\flag.txt` | WAF blocked | Still contains `..` |
| Dot-dot-semicolon | `/..;/flag.txt` | WAF blocked | Contains `..` |
| Double dots variations | `/....//flag.txt` | WAF blocked | Contains `..` |

### Unicode Normalization Attempts

| Character | Unicode | Result |
|-----------|---------|--------|
| ONE DOT LEADER | U+2024 (․) | Bypasses WAF, file not found |
| FULLWIDTH FULL STOP | U+FF0E (．) | Bypasses WAF, file not found |
| SMALL FULL STOP | U+FE52 (﹒) | Bypasses WAF, file not found |
| TWO DOT LEADER | U+2025 (‥) | Bypasses WAF, file not found |

**Conclusion:** Unicode dots bypass the WAF check but are NOT normalized to ASCII `.` during file path resolution.

### Invisible Character Injection

| Character | Hex | Result |
|-----------|-----|--------|
| Zero-width space | U+200B | Bypasses WAF, file not found |
| Soft hyphen | U+00AD | Bypasses WAF, file not found |
| DEL | 0x7F | Bypasses WAF, file not found |
| Backspace | 0x08 | Bypasses WAF, file not found |

**Conclusion:** Invisible characters between dots bypass WAF but are NOT stripped during path processing.

### Absolute Path Attempts

| Technique | Payload | Result |
|-----------|---------|--------|
| Double slash | `//flag.txt` | "Something wrong!!" |
| Triple slash | `///flag.txt` | "Something wrong!!" |
| Proc filesystem | `/proc/self/root/flag.txt` | "Something wrong!!" |
| Proc cwd | `/proc/self/cwd/flag.txt` | "Something wrong!!" |

**Note:** These bypass the WAF but fail to read the file.

### HTTP Protocol Manipulation

| Technique | Result |
|-----------|--------|
| HTTP/0.9 request | No response |
| Request smuggling | Not effective |
| Host header injection | No effect on path |
| CRLF injection | Bad request |
| Different methods (POST, TRACE, COPY) | Method not allowed or error |

### Template Injection Attempts

| Technique | Result |
|-----------|--------|
| Jinja2 `{{config}}` in path | "Something wrong!!" |
| Format string `{config}` in path | "Something wrong!!" |
| SSTI via query params | "Invalid key" errors |

### Other Attempts

| Technique | Result |
|-----------|--------|
| Null byte injection | 500 Internal Server Error |
| Very long paths | WAF still triggered |
| Glob patterns (`*`, `?`) | "Something wrong!!" |
| Cookie injection | No effect |
| Debug endpoints (`/console`, `/debug`) | "Something wrong!!" |

---

## 4. Invalid Hypotheses and Misdirections

### Hypothesis: Unicode NFKC Normalization
**Theory:** App normalizes Unicode to ASCII after WAF check
**Status:** DISPROVEN - Unicode characters are preserved in path, not normalized

### Hypothesis: Invisible Character Stripping
**Theory:** Zero-width characters stripped during path processing
**Status:** DISPROVEN - Characters remain in path

### Hypothesis: Double Slash Absolute Path
**Theory:** `//flag.txt` makes filename `/flag.txt` which `os.path.join` treats as absolute
**Status:** DISPROVEN - Still returns "Something wrong!!"

### Hypothesis: Format String Vulnerability
**Theory:** `{a}` in template indicates format string injection
**Status:** UNLIKELY - No parameter injection point found

### Hypothesis: Template Injection via Path
**Theory:** Path is rendered through Jinja2 template
**Status:** DISPROVEN - Format strings in path don't execute

### Hypothesis: Proc Filesystem Bypass
**Theory:** Use `/proc/self/root/flag.txt` to access root filesystem
**Status:** DISPROVEN - Returns "Something wrong!!"

---

## 5. Remaining Uncertainties

### Critical Questions
1. **What method does the app use to construct file paths?**
   - `os.path.join()`? `pathlib.Path.joinpath()`? String concatenation?

2. **What is the templates directory location?**
   - `/app/templates/`? Current working directory?

3. **Why does only `index.html` work?**
   - Is it the only file in templates directory?
   - Is there a whitelist?
   - Is there additional filtering?

4. **What does the `@app.after_request` hint mean?**
   - Is it intentionally misleading?
   - Does it indicate post-processing of responses?

5. **What is the significance of "WaF" capitalization?**
   - W and F uppercase, a lowercase
   - Possible hint?

### Parameter Fuzzing Results (COMPLETED)
- **Root endpoint (`/`)**: All tested parameters return "Invalid key: X"
- **index.html endpoint**: All tested parameters return "Invalid key: X"
- **huraaaaa.html endpoint**: All parameters accepted but return "Something wrong!!"
- **Conclusion**: No parameter injection point found - vulnerability is NOT parameter-based

---

## 6. Completed Investigation Steps

### Parameter Fuzzing (COMPLETED - NO VALID PARAMS FOUND)
- Tested all single characters (a-z, 0-9)
- Tested common parameter names (file, path, name, template, config, etc.)
- Tested Flask context variables (config, app, self, request, session, g)
- **Result**: All parameters on `/` and `/index.html` return "Invalid key: X"
- **Result**: All parameters on `/huraaaaa.html` return "Something wrong!!" (accepted but file not found)

### Werkzeug 2.0.3 Research (COMPLETED)
- **CVE-2024-49766**: Path traversal via UNC paths - Windows only, not applicable
- **CVE-2024-49767**: Resource exhaustion via MultiPartParser - DoS, not relevant
- **CVE-2025-66221**: Windows device name DoS - Windows only, not applicable
- **Conclusion**: No relevant Linux-based path traversal CVEs found

### Absolute Path Technique (TESTED - FAILED)
- Tried `//flag.txt` to make filename `/flag.txt` (absolute path)
- Tried `//etc/passwd` - returns "Something wrong!!" (WAF bypassed but file not found)
- **Conclusion**: App likely uses `safe_join()` or string concatenation, not `os.path.join()`/`pathlib`

## 7. Remaining Hypotheses

### High Probability
1. **Safe path joining**: App uses Flask's `safe_join()` which prevents all path escapes
2. **Hardcoded template directory**: Only files in templates dir accessible, no escape possible
3. **Different vulnerability class**: Solution may not be path traversal at all

### Medium Probability
4. **Race condition (TOCTOU)**: Exploit timing between WAF check and file read
5. **Template injection via file content**: If we can write to templates dir
6. **Hidden endpoint**: Another route exists that bypasses the WAF

### Low Probability
7. **Symlink in templates dir**: A symlink pointing to /flag.txt
8. **Python-specific path quirk**: Some undocumented behavior

## 8. Remaining Next Steps

1. **Test for TOCTOU race condition**
2. **Search for hidden endpoints via common paths**
3. **Check if there's a way to write files to templates dir**
4. **Investigate if the challenge has a completely different solution**

---

## 7. Key Observations Summary

1. **WAF is simple but effective**: Substring check for `..` and `%`

2. **Only one file accessible**: `index.html` - suggests limited templates directory

3. **Unicode bypass works but doesn't help**: WAF bypassed, but filesystem doesn't normalize

4. **Absolute path technique unsuccessful**: Despite Python path joining behavior, `//flag.txt` doesn't work

5. **No parameter injection point found**: All tested parameters rejected

6. **Challenge worth 290 points**: Suggests moderately difficult, not trivial solution

---

## 8. Attack Surface Map

```
Target: http://45.56.66.96:7789/

Routes:
├── / (GET)
│   └── Returns index.html
│   └── Query params: VALIDATED (most rejected)
│
├── /<path:filename> (GET)
│   └── WAF check: ".." and "%" blocked
│   └── Only index.html accessible
│   └── All other paths: "Something wrong!!"
│
└── /huraaaaa.html (GET) [Form target]
    └── Returns "Something wrong!!"
    └── May accept different params?

WAF Rules:
├── Block: ".." substring
└── Block: "%" substring

Bypasses Found (but ineffective for file read):
├── Unicode dots (U+2024, U+FF0E, U+FE52)
├── Invisible characters (ZWSP, soft hyphen)
└── Double slashes for absolute paths
```

---

*Last Updated: 2026-01-20*
*Status: In Progress - WAF bypass technique not yet identified*
