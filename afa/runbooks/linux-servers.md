# Linux servers

For: the Linux administrator. Time: 20 minutes for each server. You need: root, and a second disk or a share to write to.

We send you one small script, `afa-collect-linux.sh`. It is plain text, so you can read it first. It only reads the server and puts everything into one file. It installs nothing and changes nothing. It leaves out password hashes, private keys and the settings that programs were started with. Command lines and shell histories are in it as they were typed.

## With the drive that we give you

1. **Do not restart the server** and do not clean up any files or users.
2. Connect the drive and mount it. In its folder that begins with `AFA`, start one file: `sh /mnt/usb/AFA-<case>/collect-this-linux-server.sh`. If your account cannot write to the drive, put `sudo` before it.
3. Type your password when `sudo` asks. Wait until it says "Done", then unmount the drive. If it says STOP, take the drive out and call us.
4. Tell us the server's time zone, and its time next to your own at the same moment.

## With the script alone

1. **Do not restart the server** and do not clean up any files or users.
2. Connect a USB drive or a share. Write to it and not to the server's own disk.
3. Copy the script there and run it as root. Give the file the server's name:

```bash
sudo sh /mnt/usb/afa-collect-linux.sh 90 > /mnt/usb/web-01.afa
```

4. Wait until the prompt comes back. The last line of the file then begins with `Z`. You can check it with `tail -n 1 /mnt/usb/web-01.afa`.
5. Tell us the server's time zone, and its time next to your own at the same moment.
6. Hand the file over as the runbook "How to hand files to us" says.

## If you use UAC already

UAC is a free, open collection script (https://github.com/tclahr/uac/releases). We can read its archive as well. Run `./uac -p ir_triage /mnt/usb` as root from its folder, and send us the `.tar.gz` file and the `.log` file beside it.

## If you cannot run a script there

Copy `/var/log` whole, with the older files in it, and `/etc`, but without passwords and keys: leave out `/etc/shadow`, `/etc/shadow-`, `/etc/gshadow`, `/etc/gshadow-`, `/etc/krb5.keytab`, `/etc/ssl/private` and `/etc/ssh/ssh_host_*_key`. Keep the folder structure.
