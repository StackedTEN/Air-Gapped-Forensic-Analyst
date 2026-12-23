# Linux servers

For: the Linux administrator. Time: 20 minutes for each server. You need: root, and a second disk or a share to write to.

We use UAC, a free, open collection script that only reads the server and packs its logs.

## Steps

1. **Do not restart the server** and do not clean up any files or users.
2. On another computer, download UAC from its project page, https://github.com/tclahr/uac/releases, and unpack it onto a USB drive or a share.
3. On the server, connect that drive. Write to it and not to the server's own disk.
4. Run it as root from its folder:

```bash
./uac -p ir_triage /mnt/usb
```

5. Send us the `.tar.gz` file and the `.log` file beside it, as they are.
6. Tell us the server's time zone, and its time next to your own at the same moment.
7. Hand the files over as the runbook "How to hand files to us" says.

## If you cannot run a script there

Copy `/var/log` whole, with the older files in it, and `/etc`, but without passwords and keys: leave out `/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`, `/etc/gshadow-`, `/etc/krb5.keytab`, `/etc/ssl/private` and `/etc/ssh/ssh_host_*_key`. Keep the folder structure.
