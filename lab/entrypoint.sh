#!/bin/bash
# Arrancar nginx en background
nginx -g 'daemon off;' &
# Arrancar sshd en foreground
/usr/sbin/sshd -D
