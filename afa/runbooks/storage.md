# Storage systems and NAS devices

For: the person who looks after the storage. Time: 30 minutes for each system. You need: administrator access to it.

Attackers who want a ransom delete snapshots and backups on the storage first. The storage writes down who signed in and who deleted what. Its snapshots may also be the quickest way back, and they show how files looked before.

> Do not restart, reset or update the system, and do not restore anything onto it, before the logs are out and the snapshots are safe.

## Steps

1. **Keep the snapshots that exist.** Stop the schedule or the rule that deletes old ones, and note when you did. If your system can lock a snapshot, lock the newest ones from before it began. Delete none to make room.
2. **Note which snapshots and backups are missing** that should be there, with their usual times. Do not try to bring them back.
3. **Export the logs, as far back as they go.** We need sign-ins, rejected sign-ins, changes of settings and accounts, and deleted snapshots, volumes and shared folders.
   - **NetApp ONTAP:** `security audit log show` shows who gave which command. The files lie on each node in `/mroot/etc/log/mlog` and can be fetched with a web browser. Up to 49 of them are kept, one for each day or 100 MB, so a busy system reaches back less far. If auditing of file access is on, send those EVTX or XML files too.
   - **Synology:** Log Center, export as CSV. If the logs are sent to another server, that server's copy too.
   - **QNAP:** QuLog Center, Local Device, Event Log and then Access Log, each exported as CSV.
   - **Others:** the audit log and the event log. The vendor's support can tell you which file has the administrators' commands.
4. **Export the list of accounts and of what each may do.** Leave passwords and keys out.
5. **Tell us the time zone** the system writes, and its time next to your own at the same moment.
6. Hand the files over as the page "How to hand files to us" says.

We read these files by hand. Our tool keeps them with their hash, and does not read them by itself yet.

## Do not

- Do not open an export in Excel and save it again.
- Do not delete encrypted files or the note beside them.
- Do not connect a backup device that is safely disconnected, not even for a quick look.
- Do not disable a storage account that you do not know. Tell us at once: accounts are closed together.
