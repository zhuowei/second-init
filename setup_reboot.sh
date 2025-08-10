#!/system/bin/sh
set -e
setenforce 0
umount /mnt/2 || true
rm -r /mnt/2 || true
mkdir /mnt/2
mount -o rw -t tmpfs tmpfs /mnt/2
cp /data/local/tmp/busybox /mnt/2/
cp /data/local/tmp/2 /mnt/2/
(cd /mnt/2; zcat </data/local/tmp/initramfs | cpio -i)
echo -n 1 >/dev/enforce
mount -o bind /dev/enforce /sys/fs/selinux/enforce
/data/local/tmp/second_init
