# Who had which address: DHCP, DNS and proxy logs

For: the network or Windows administrator. Time: 30 minutes.

Most records name a machine only by its address, and addresses move from one machine to another. The DHCP server knows who had an address at a given time. The DNS server and the proxy know which machines asked for the attacker's site.

> A Windows DHCP server keeps one log file for each day of the week and writes over it a week later. Copy them today.

## Steps

1. **DHCP server (Windows):** copy `C:\Windows\System32\dhcp\DhcpSrvLog-*.log` from every DHCP server. If our collector runs on that server, it takes them by itself.
2. **DNS server (Windows):** if debug logging was already on, copy the log file named in the DNS console under Properties, Debug Logging. If it was off, tell us. Do not switch it on without asking.
3. **Web proxy or web filter:** export the last 30 days for all users, or as far back as it goes. With it: the time zone and how long you keep the data.
4. **If a firewall or router gives out the addresses**, export its lease table today, because most of them keep only the current one.
5. Hand the files over as the runbook "How to hand files to us" says.
