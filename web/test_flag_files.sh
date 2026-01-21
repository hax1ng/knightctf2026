#!/bin/bash
echo "Testing /flag.html:"
printf 'GET /flag.html HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789

echo ""
echo "Testing /flag.txt.html:"
printf 'GET /flag.txt.html HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789
