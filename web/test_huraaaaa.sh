#!/bin/bash
echo "Testing /huraaaaa.html with {a} parameter:"
printf 'GET /huraaaaa.html?%%7Ba%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 25 nc 45.56.66.96 7789
