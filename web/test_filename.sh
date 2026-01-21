#!/bin/bash
echo "Testing {filename} parameter:"
printf 'GET /?%%7Bfilename%%7D=index.html HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 25 nc 45.56.66.96 7789
