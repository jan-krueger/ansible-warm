#!/bin/sh
(yes; echo "yes rc $?") | head -1
grep SigIgn /proc/self/status
