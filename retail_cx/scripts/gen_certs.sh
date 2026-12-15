#!/bin/sh
# Self-signed TLS cert for local prod-like runs. Replace with a real cert in production.
mkdir -p deploy/certs
openssl req -x509 -nodes -newkey rsa:2048 -days 365 -subj "/CN=localhost" -keyout deploy/certs/tls.key -out deploy/certs/tls.crt
chmod 644 deploy/certs/tls.key
