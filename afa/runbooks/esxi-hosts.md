# ESXi hosts: save the logs, do not restart

For: the VMware administrator. Time: 15 to 30 minutes for each host. You need: root or an administrator's account on the host.

> Do not restart the host and do not let anything restart it. ESXi can keep its logs in memory only, above all when it starts from a USB stick, an SD card or the network. Then a restart erases the one place that shows who logged in and what was typed. Broadcom describes this in its articles 317690 and 317689.

Do not upgrade it, do not put it into maintenance mode and do not start "repairing" virtual machines. Also tell your cluster's update manager to stop, because it restarts hosts by itself.

## Steps

1. **Look where the logs are.** In the vSphere Client: the host, Configure, System, Advanced System Settings. Send us a screenshot of the two values below. If they point to `/tmp` or are empty, this host is the most urgent one.
   - `Syslog.global.logDir`
   - `ScratchConfig.CurrentScratchLocation`
2. **Make a support bundle.** On the host's own web page: Monitor, Logs, Generate support bundle. Or in its shell, writing to a datastore that was not encrypted:

```bash
vm-support -w /vmfs/volumes/<datastore>/
```

3. **If the bundle fails**, copy these folders as they are: `/var/run/log/`, `/var/log/` and `/scratch/log/`. Take the older files ending in `.gz` too.
4. **If you have a syslog server**, export its copy for these hosts as well, for the last 90 days or as far as it goes. Someone with root on the host can change its files. That copy is harder to reach.
5. **Look at the datastores** in the datastore browser and write down: names of files with a new ending, and text files that look like a ransom note. Do not delete, rename or open them.
6. **Do not remove snapshots**, and do not switch virtual machines on again.
7. Write down the host's time and your own time at the same moment.
8. Hand the files over as the runbook "How to hand files to us" says, one folder for each host.

Instead of steps 2 and 3 we can read the host over SSH. That needs SSH for an hour: see "ESXi: open SSH for one hour, and close it again".

## If a host was already restarted

Say when. Do the steps all the same: part of the logs may be on disk, and the copy on the syslog server is not affected.
