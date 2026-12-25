# AFA's own collector for an ESXi host. It is sent with the connection (afa/overssh.py), and nothing is copied to the host.
#
# It only reads: esxcli commands that end in "list", "get" or "verify" (Broadcom, ESXCLI reference), vim-cmd's list of virtual
# machines, and the files named below. It changes no setting, writes no file, stops nothing and contacts no machine.
# Never read: /etc/shadow, private keys, the files of virtual machines.
#
# The stream: "AFA-ESXI 1 <version>", sections as in afa-collect-linux.sh ("S text <name>", lines behind a "|", "E <state>
# <detail>"), "Z <number of sections>", then "T", the logs as one tar archive, and "AFA-END <0 or 1>".
#
# ESXi's shell is BusyBox. It has no base64, tr or id, so none of them is used here.
VERSION=1.0.0
PATH=/bin:/sbin:$PATH
export PATH
n=0
lines() { awk '{ print "|" $0 }'; }
ask() {
  name=$1; shift; n=$((n + 1))
  echo "S text live:$name"
  bad=$( { { "$@" 2>/dev/null || echo 1 >&3; } | lines >&4; } 3>&1 )
  if [ -n "$bad" ]; then echo "E partial the host did not answer this in full"; else echo "E read "; fi
}
{
echo "AFA-ESXI 1 $VERSION"
ask at date -u +%Y-%m-%dT%H:%M:%SZ
ask process esxcli --formatter=csv system process list
ask ps ps -c
ask connections esxcli --formatter=csv network ip connection list
ask running esxcli --formatter=csv vm process list
ask machines vim-cmd vmsvc/getallvms
ask version esxcli system version get
ask hostname esxcli system hostname get
ask uptime esxcli system stats uptime get
ask installed esxcli system stats installtime get
ask signatures esxcli --formatter=csv software vib signature verify
ask packages esxcli --formatter=csv software vib list
ask acceptance esxcli software acceptance get
ask accounts esxcli --formatter=csv system account list
ask permissions esxcli --formatter=csv system permission list
ask firewall esxcli network firewall get
ask rulesets esxcli --formatter=csv network firewall ruleset list
ask kernel esxcli --formatter=csv system settings kernel list
ask encryption esxcli system settings encryption get
ask syslog esxcli system syslog config get
ask addresses esxcli --formatter=csv network ip interface ipv4 get
for f in /etc/passwd /etc/rc.local.d/local.sh /etc/profile.local /var/spool/cron/crontabs/root /etc/ssh/keys-*/authorized_keys; do
  if [ -f "$f" ]; then n=$((n + 1)); echo "S text file:$f"; lines < "$f"; echo "E read "; fi
done
echo "Z $n"
echo T
} 4>&1
set --
for f in /scratch/log/auth.* /scratch/log/shell.* /scratch/log/hostd.* /scratch/log/vobd.* /scratch/log/vpxa.* /var/run/log/auth.* /var/run/log/shell.* /var/run/log/hostd.* /var/run/log/vobd.* /var/run/log/vpxa.*; do
  [ -f "$f" ] || continue
  f=$(readlink -f "$f")
  case " $* " in *" $f "*) ;; *) set -- "$@" "$f" ;; esac
done
bad=0
if [ $# -gt 0 ]; then tar -cf - "$@" 2>/dev/null || bad=1; fi
echo
echo "AFA-END $bad"
