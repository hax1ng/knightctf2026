#!/bin/bash
echo "Testing {0} in detail:"
printf 'GET /?%%7B0%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 20 nc 45.56.66.96 7789
