#!/bin/sh
# Checks a gateway image without starting the stack: the programs that DLP runs
# are there and work for the image's user with a read-only root file system, no
# capabilities and a limit on the address space, and the program in the image
# accepts the shipped configurations without a warning.
#
#   deploy/check-image.sh [image]        (default: secmail)
set -eu

image="${1:-secmail}"
cd "$(dirname "$0")"

run() {
  docker run --rm --network none --read-only --tmpfs /tmp --cap-drop ALL \
    --security-opt no-new-privileges "$@"
}

run --entrypoint /bin/sh "$image" -euc '
  [ "$(id -u):$(id -g)" = 65532:65532 ] || { id; exit 1; }
  test -s /etc/ssl/certs/ca-certificates.crt
  for t in tesseract 7z pdftoppm pdftotext heif-dec; do
    command -v $t >/dev/null || { echo "missing: $t"; exit 1; }
  done
  ulimit -v 1048576   # 1 GiB: the smallest limit the gateway gives a tool
  langs=$(tesseract --list-langs)
  for l in kor eng; do echo "$langs" | grep -qx $l || { echo "no OCR data: $l"; exit 1; }; done
  7z i | grep -q " Rar5$" || { echo "7-Zip cannot unpack RAR"; exit 1; }
  for d in dav1d libde265; do heif-dec --list-decoders | grep -qi $d || { echo "no HEIF decoder: $d"; exit 1; }; done
  mock-analyzer -h 2>&1 | grep -q reply-redis
'

# What the compose files set.
set -- -e SECMAIL_SESSION_SECRET=0123456789abcdef0123456789abcdef \
  -e SECMAIL_INTERNAL_TOKEN=check-internal-token -e SECMAIL_ADMIN_TOKEN=check-admin-token-01 \
  -e S3_ACCESS_KEY=x -e S3_SECRET_KEY=x -e SECMAIL_REDIS_PASSWORD=x \
  -e MAIL_DOMAIN=example.com -e MAIL_TIMEZONE=Asia/Seoul \
  -e PORTAL_BASE_URL=http://localhost:8080 -e MAIL_CONTAINER_IP=172.29.0.10
for c in config.docker.yaml config.postfix.yaml; do
  out=$(run "$@" -v "$PWD/$c:/etc/secmail/config.yaml:ro" "$image" \
    validate-config -config /etc/secmail/config.yaml 2>&1) || { echo "$out"; exit 1; }
  case "$out" in *warning:*) echo "$c: $out"; exit 1 ;; esac
done
echo "$image: OK"
