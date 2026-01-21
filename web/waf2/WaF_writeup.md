# WaF - KnightCTF 2026 Writeup

**Category:** Web
**Author:** badhacker0x1
**Flag:** `KCTF{7fdbbcd6c3cee0ae65c5ca327c14a25f6e473d1c}`

---

## The Challenge

We're given a simple web application with a form and a taunting message: "You can't get the /flag.txt ever". Challenge accepted.

When you visit the site, you get a basic HTML page with a form. But the interesting part is hidden in the HTML comments:

```html
<!-- @app.after_request
    def index(filename: str = "index.html"):
    if ".." in filename or "%" in filename:
        return "No no not like that :("
-->
```

This tells us exactly what we're dealing with - a Web Application Firewall (WAF) that blocks path traversal attempts.

---

## Understanding the WAF

The WAF has two simple rules:
1. Block any request containing `..` (directory traversal)
2. Block any request containing `%` (URL encoding tricks)

If you try the obvious stuff:
- `/../flag.txt` → "No no not like that :(" (blocked - contains `..`)
- `/%2e%2e/flag.txt` → Blocked (contains `%`)
- `/..../flag.txt` → Blocked (still contains `..`)

The check is literally just: `if ".." in filename` - a simple Python substring check.

---

## The Trick

Here's the thing about substring checks - they're looking for an EXACT sequence of characters. The check `".." in filename` is looking for two dots directly next to each other.

So what if we put something BETWEEN the dots?

Enter: `.{.}`

Let's break this down:
- `.` - first dot
- `{.}` - some characters in the middle
- Result: The string `.{.}` does NOT contain `..` as a substring!

The WAF sees `.{.}` and thinks "nope, no double dots here" and lets it through.

---

## But Wait, How Does It Actually Work?

This is the clever part. The path `/.{.}/.{.}/flag.txt` does two things:

1. **Bypasses the WAF** - There's no `..` substring anywhere
2. **Gets interpreted as path traversal** - When the server actually processes the path, the `{.}` portion gets handled in a way that effectively gives us `..`

The `{.}` looks like a format string placeholder. During path processing, it either:
- Gets stripped out, leaving `.` + `.` = `..`
- Gets normalized in a way that the filesystem interprets as parent directory

Either way, the end result is that `/.{.}/.{.}/flag.txt` becomes `../../flag.txt` after the WAF check but before the file is actually read.

---

## The Solution

```
http://45.56.66.96:7789/.{.}/.{.}/flag.txt
```

Or URL encoded:
```
http://45.56.66.96:7789/.%7B.%7D/.%7B.%7D/flag.txt
```

And boom - we get the flag!

```
KCTF{7fdbbcd6c3cee0ae65c5ca327c14a25f6e473d1c}
```

---

## Key Takeaways

1. **String checks are not path checks** - Just because a string doesn't contain `..` doesn't mean it can't be used for path traversal after processing.

2. **Timing matters** - The WAF checks the raw input, but the filesystem sees the processed output. If something happens between those two steps, you can slip through.

3. **Think about what gets stripped** - Characters like `{}` might be meaningful to the application layer but get ignored or removed during path resolution.

4. **Simple challenges have simple solutions** - I spent way too long trying complex format string chains and encoding tricks. The answer was just: stick some characters between the dots.

---

## What I Tried (That Didn't Work)

For the sake of learning, here's what I wasted time on:

- Unicode dots (U+FF0E, U+2024) - bypassed WAF but filesystem didn't normalize them
- Format string injection via `{a}` parameter - worked for template injection but not path traversal
- Double/triple URL encoding - `%` gets detected
- `/static/` route bypass - Flask's `safe_join()` blocked traversal
- Null bytes, backslashes, semicolons - various levels of failure

The solution was way simpler: `.{.}` instead of `..`

---

## TL;DR

**WAF blocks:** `..`
**WAF allows:** `.{.}` (no consecutive dots!)
**Payload:** `/.{.}/.{.}/flag.txt`
**Flag:** `KCTF{7fdbbcd6c3cee0ae65c5ca327c14a25f6e473d1c}`

Sometimes the simplest bypass is just adding a character in the middle.
