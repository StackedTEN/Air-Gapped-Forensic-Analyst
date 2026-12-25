# Macs

For: the person who looks after the Macs. Time: up to 40 minutes for each Mac, most of it waiting. You need: an administrator account on it, and a USB drive or a share.

We send you one small script, `afa-collect-macos.sh`. It is plain text, so you can read it first. It only reads the Mac and puts everything into one file. It installs nothing and changes nothing. It leaves out password hashes, keychains, private keys, mail, messages and browsers. Command lines and shell histories are in it as they were typed.

> Do not restart the Mac, do not log out, and do not install updates before this is done. What is running now is gone after a restart.

## With the drive that we give you

1. Connect the drive and open the folder on it whose name begins with `AFA`.
2. Double-click `Collect-this-Mac.command`. If macOS asks whether Terminal may open files on the drive, say yes. If it does not open the file at all, open Terminal, type `sh` and a space, drag the file into the window and press Enter. Do not switch any protection off.
3. Type the password of an administrator of this Mac when the window asks. Nothing shows while you type.
4. Keep a laptop on its power supply and open. Wait until the window says "Done", then eject the drive. If it says STOP, take the drive out and call us.
5. Tell us the Mac's time next to your own at the same moment.

## With the script alone

1. Connect the USB drive and copy the script to it.
2. Open Terminal and run the script as administrator. Give the file the Mac's name:

```bash
sudo sh /Volumes/USB/afa-collect-macos.sh 30 > /Volumes/USB/mac-01.afa
```

3. Wait until the prompt comes back. That can take from a few to 40 minutes. The last line of the file then begins with `Z`. You can check it with `tail -n 1 /Volumes/USB/mac-01.afa`.
4. Tell us the Mac's time next to your own at the same moment.
5. Hand the file over as the page "How to hand files to us" says.

macOS keeps some folders even from an administrator. If you decide to let Terminal read them for this, open System Settings, Privacy & Security, Full Disk Access, and switch Terminal on. Start Terminal again, and switch it off again afterwards. Without it the script says what it could not read.

## If we are to collect over the network

We can do the same over SSH, one Mac after the other. macOS calls it Remote Login. We never switch it on ourselves.

1. Write down whether it is on now. That is what it goes back to.
2. Tell your security team which Mac it is, the time, and the address we come from.
3. Open System Settings, General, Sharing. Click the info button beside Remote Login and switch it on.
4. Under "Allow access for" choose "Only these users" and add only the account that we use. It has to be an administrator.
5. The switch "Allow full disk access for remote users" lets us read what macOS otherwise keeps back. It is your decision. If you switch it on, switch it off again afterwards.
6. Read us the Mac's own fingerprint by phone. This command shows it: `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`
7. When we say that we are done, switch Remote Login back to what it was, and change the password that we used.

## Do not

- Do not delete an app, a user or a file that looks wrong. Write down its name and tell us.
- Do not run a cleaning tool or a second antivirus.
- Do not erase the Mac over your device management, even if that is the usual step for a lost one.
