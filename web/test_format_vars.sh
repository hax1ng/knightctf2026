#!/bin/bash
echo "Testing {self}:"
printf 'GET /?%%7Bself%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789 | head -10

echo ""
echo "Testing {request}:"
printf 'GET /?%%7Brequest%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789 | head -10

echo ""
echo "Testing {config}:"
printf 'GET /?%%7Bconfig%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789 | head -10

echo ""
echo "Testing {app}:"
printf 'GET /?%%7Bapp%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789 | head -10
