#!/bin/bash
echo "Testing {config} with longer timeout:"
printf 'GET /?%%7Bconfig%%7D=test HTTP/1.0\r\nHost: x\r\n\r\n' | timeout 60 nc 45.56.66.96 7789
