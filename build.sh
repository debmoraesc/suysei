#!/bin/sh
set -eu
mkdir -p public/denuncias/nova
cp public/index.html public/denuncias/index.html
cp public/index.html public/denuncias/nova/index.html
printf 'User-agent: *\nDisallow: /\n' > public/robots.txt
