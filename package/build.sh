#!/bin/sh
# Build the IOx package: package/out/package.tar
#
#   BUSYBOX=/path/to/static-arm64-busybox IOXCLIENT=/path/to/ioxclient package/build.sh
#
# Needs go, mke2fs (e2fsprogs) and Cisco's ioxclient. IOx expects a shell inside the image, hence the busybox
# (Debian/Ubuntu: the arm64 "busybox-static" package).
set -e
: "${BUSYBOX:?set BUSYBOX to a static arm64 busybox}"
IOXCLIENT=${IOXCLIENT:-ioxclient}
cd "$(dirname "$0")"
file -L "$BUSYBOX" | grep -q "aarch64.*static" || { echo "$BUSYBOX is not a static arm64 program"; exit 1; }
rm -rf out && mkdir -p out/rootfs out/conf
for d in bin data dev etc proc sys tmp usr/bin var/run; do mkdir -p out/rootfs/$d; done
chmod 1777 out/rootfs/tmp
install -m 755 "$BUSYBOX" out/rootfs/bin/busybox
for a in sh cat chmod env mkdir sleep; do ln -s busybox out/rootfs/bin/$a; done
(cd .. && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags="-s -w" -o package/out/rootfs/unifiap .)
cp package.yaml out/conf/
mke2fs -q -t ext2 -O ^metadata_csum,^64bit -d out/rootfs -E root_owner=0:0 -F out/conf/rootfs.img 12288
"$IOXCLIENT" package --skip-signing out/conf
mv out/conf/package.tar out/package.tar
ls -l out/package.tar
