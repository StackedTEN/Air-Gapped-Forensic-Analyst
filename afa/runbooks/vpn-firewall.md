# VPN and firewall logs

For: the network administrator. Time: 30 to 60 minutes. You need: administrator access to the device and to your syslog server, if there is one.

A break-in often starts with a VPN login. The device knows who logged in, from which outside address and which inside address the client got. No other machine in your network knows that.

> Do not restart or update the device before the logs are out. Many devices keep the newest logs in memory only. Fortinet, for example, says that logs in memory are lost with every restart. On a busy device the memory can be full within hours.

## Steps

1. **Export the log for the last 30 days**, or as far back as it goes. We need VPN logins, logouts and rejected logins.
   - **FortiGate:** Log & Report, Events, VPN Events, then the download button. Look under Log Settings whether logs go to memory, to disk or to a FortiAnalyzer, and export from all of them.
   - **Cisco ASA or FTD:** the syslog server's file. On the device itself `show logging` prints a small memory of 1 MB at most, so save that at once, before it is written over. Then `show vpn-sessiondb anyconnect` for who is connected now.
   - **Palo Alto GlobalProtect:** Monitor, Logs, GlobalProtect, then the export to CSV.
   - **SonicWall:** Monitor, Logs, System Logs, then the export, or the syslog server's file.
   - **Citrix NetScaler:** `/var/log/ns.log` and the older `ns.log.*.gz`.
2. **Export the traffic logs** for the same time if you have them: connections from inside to outside with their amounts of data. They answer what left the company. We keep them for that question.
3. **Save the device's configuration**, with the passwords left out. Say which users may use the VPN, and which of them need a second factor.
4. **Tell us the time zone** the device writes, whether its clock is set over the network (NTP), and the device's time next to your own.
5. Hand the files over as the runbook "How to hand files to us" says.

## Do not

- Do not open the export in Excel and save it again.
- Do not delete or disable unknown VPN users by yourself. Tell us at once: they are closed together with everything else, and a session that is open can stay open after its user was disabled.
