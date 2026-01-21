#!/bin/bash
echo "Testing various file names in templates directory:"
files="flag flag.html flag.txt.html config config.html settings settings.html secret secret.html admin admin.html debug debug.html .htaccess .env env"
for f in $files; do
    echo -n "$f: "
    printf "GET /$f HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 10 nc 45.56.66.96 7789 2>/dev/null | head -1
    sleep 1
done
