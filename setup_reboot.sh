#!/system/bin/sh
set -e
setenforce 0
umount /mnt/2 || true
rm -r /mnt/2 || true
mkdir /mnt/2
mount -o rw -t tmpfs tmpfs /mnt/2
cp /data/local/tmp/busybox /mnt/2/
cp /data/local/tmp/2 /mnt/2/
/data/local/tmp/second_init
