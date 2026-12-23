# Taking a memory image without AFA

AFA has no driver, so it cannot take an image of a host's whole memory by itself. It can make Windows' own kernel dump, or start a capture tool that you bring, and record both ([v2.17](v2.17.md)). When you take an image without it, do it before anyone reboots the host. AFA reads what Volatility 3 makes of it.

Take the image **before** running other tools. Each program you start overwrites a little of what you are looking for.

## A virtual machine: take a snapshot

This is the best way. Nothing runs inside the guest, and a program in its kernel cannot interfere.

- **VMware:** take a snapshot **with** "Snapshot the virtual machine's memory" ticked. Copy the `.vmem` and `.vmsn` files from the datastore. For a suspended machine, copy the `.vmss` as well.
- **Hyper-V:** take a standard checkpoint, not a production one. Only a standard checkpoint holds the memory. Copy the `.VMRS` file. Volatility cannot read that format by itself, so it has to be converted first.
- **Cloud machines:** a disk snapshot does not hold the memory. Use the next section.

Do not suspend or snapshot a domain controller or a cluster node without asking the customer's administrator first.

## A physical machine

Use a memory tool that your firm has approved, from a USB stick or a share, as an administrator. It loads a driver and writes a file as large as the memory. Write that file to another disk, never to the host's own.

- Tell the customer's security team first. Their product may block the driver.
- With Windows' memory integrity on, some tools fail or crash the host. Test the tool on the same version of Windows first.

## Afterwards

1. Hash the image at once, and keep the hash with your notes: `Get-FileHash <image> -Algorithm SHA256`.
2. The image holds passwords and keys. Store it encrypted.
3. On your own machine, run Volatility 3 with JSON output, one file for each plugin:

   ```bash
   vol -q -r json -f <image> windows.malfind > malfind.json
   vol -q -r json -f <image> windows.psxview > psxview.json
   ```

4. Read the results beside the host's package:

   ```bash
   python -m afa.cli memory --package <package> --vol <folder with the json files>
   ```

If you can do only one thing before the host is switched off, take the AFA package. If you can do two, take the memory image first.
