# How to hand files to us

For: whoever sends the files. Time: 10 minutes for each delivery.

Later, someone may ask whether the file in our report is the one you had. A hash settles that. It is a fingerprint: if one letter of the file changes, the hash changes.

## Steps

1. **Do not open, sort or trim the files first.** Send them as they came out of the device. A log that was opened and saved in Excel is a different file.
2. **Put the files of one machine into one folder** with the machine's name.
3. **Make the hash of every file.** In PowerShell, in the folder above:

```powershell
Get-ChildItem .\logs -Recurse -File | Get-FileHash -Algorithm SHA256 | Export-Csv hashes.csv -NoTypeInformation
```

On Linux (on a Mac, write `shasum -a 256` instead of `sha256sum`):

```bash
find logs -type f -exec sha256sum {} + > hashes.txt
```

4. **Send the files the way we agreed on**, for example our SFTP address or an encrypted USB drive. Do not use the mail system that may be affected.
5. **Send the hash list another way**, for example read the first and last eight characters over the phone for the most important files.
6. **Tell us with it:** who took the files, from which machine, when, and in which time zone that machine keeps its clock.
7. **Keep your copy** until we say that ours is complete.

## Do not

- Do not put passwords, private keys or licence files into the delivery. If a file has to contain one, tell us which.
- Do not send a file twice under the same name if the content differs.
