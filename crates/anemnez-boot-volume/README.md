# anemnez-boot-volume

Whether a path lies on the boot volume group, judged from the kernel's mount table (`getfsstat`, `MNT_NOWAIT`) without
opening or stating any path on it. A mount is in the group when it comes from the same whole disk as `/`, by what the
kernel says it comes from (`f_mntfromname`), never by where it is mounted.

The one judge for anemnez-secret's guarded peer (`SECRET.md#a-guarded-peer-is-never-opened`) and Fabric's placement
(`LIFECYCLE.md#a-binary-of-ours-is-placed-on-the-boot-volume`). Off macOS there is no table to read: `kernel_mounts`
answers `None`.

MIT OR Apache-2.0.
