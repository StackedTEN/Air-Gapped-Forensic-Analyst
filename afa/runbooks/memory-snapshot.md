# Keep the memory of one important server

For: the administrator of the virtual machines. Time: 15 minutes for each server.

Some traces exist only while a machine runs: programs without a file, code that was put into another program, sometimes a key. A snapshot of a virtual machine with its memory keeps all of it, and nothing has to be started inside the machine.

## Steps

1. Do this only for the servers we name, and before anything else is run on them.
2. **VMware:** take a snapshot, and **tick "Include the virtual machine's memory"**. Check first that the datastore has room: the memory's size plus the changes.
3. **Hyper-V:** take a **standard** checkpoint. A production checkpoint does not hold the memory.
4. **Cloud machines:** a disk snapshot does not hold the memory. Tell us, and we do it another way.
5. Tell us which files were made (`.vmem` and `.vmsn`, or `.VMRS`). Do not send them yet, they are large.
6. **When we ask for them (VMware):** open the machine's folder in the datastore browser, mark the `.vmem` and the `.vmsn` file **together** and press Download. On vSAN and vVol a single file comes down as a small pointer of a few kilobytes and is of no use. Both together come as one `.zip` with the real content (Broadcom, article 388931). The `.vmem` file has to be as large as the machine's memory.

## Take care

- **Ask first for a domain controller, a database cluster or a cluster node.** A snapshot can stop them for a moment, and going back to one can do harm.
- **Never go back to this snapshot** ("revert"). It is there to be read.
- **Watch the free space.** A snapshot grows as long as it exists, and a full datastore stops every machine on it. We tell you when we have our copy. Delete the snapshot then, and only then.
- **The file holds passwords and keys.** Keep it where only the administrators can read it, and never put it into a ticket or a mail.
