#!/bin/sh
# AFA's own collector for a Linux host. One POSIX shell script that needs nothing installed.
#
#   sudo sh afa-collect-linux.sh > web-01.afa          the last 30 days of the logs
#   sudo sh afa-collect-linux.sh 90 > web-01.afa       the last 90
#
# It only reads. Everything goes to standard output as one stream, so nothing is written on the host,
# unless you send the output to a file there. It installs nothing, starts no service, changes no setting,
# contacts no machine, and attaches to no process. Reading a file can update its access time, as with any
# program that reads it.
#
# Never read: /etc/shadow, private keys, tokens, and the environment of a process, except for the three
# variables that load code into it (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT).
#
# The stream: "AFA-LINUX 1 <version>", then sections. A section is "S <encoding> <name>", its lines, each
# behind a "|", so that nothing read from the host can look like the stream's own lines, and "E <state>
# <detail>". The last line is "Z <number of sections>": without it the stream was cut off.

VERSION=1.0.0
DAYS=${1:-30}
MOST=${2:-268435456}
case "$DAYS$MOST" in *[!0-9]*) echo "usage: sh afa-collect-linux.sh [days] > host.afa" >&2; exit 2 ;; esac
if [ -t 1 ]; then echo "Send the output to a file: sudo sh afa-collect-linux.sh > host.afa" >&2; exit 2; fi
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
NL='
'
count=0; odd=0; left=0
if command -v base64 >/dev/null 2>&1; then CODE=base64; else CODE=hex; fi

begin() { count=$((count + 1)); printf 'S %s %s\n' "$1" "$2"; }
finish() { printf 'E %s %s\n' "$1" "$2"; }
lines() { awk '{ print "|" $0 }'; }
clean() { tr '\000-\037\177' ' '; }
coded() { if [ "$CODE" = base64 ]; then base64 | lines; else od -An -v -tx1 | lines; fi; }

# one file, whole, or its newest part when it is too large. A link is named and not followed
one_file() {
  case "$1" in *"$NL"*) odd=$((odd + 1)); return ;; esac
  if [ -L "$1" ]; then begin text "file:$1"; readlink "$1" | clean | lines; finish link 'a link, not followed'; return; fi
  [ -f "$1" ] || return
  if [ ! -r "$1" ]; then begin text "file:$1"; finish denied 'it may not be read'; return; fi
  size=$(wc -c < "$1" 2>/dev/null) || size=0
  begin "$CODE" "file:$1"
  if [ "${size:-0}" -gt "$MOST" ]; then tail -c "$MOST" < "$1" 2>/dev/null | coded; finish partial "the newest $MOST of $size bytes"
  else coded < "$1" 2>/dev/null; finish read "$size bytes"; fi
}
each_file() { while IFS= read -r f; do one_file "$f"; done; }

printf 'AFA-LINUX 1 %s\n' "$VERSION"
exec 2>/dev/null          # processes end while they are read; what could not be read is in the states

# ---- what is gone after a restart, in the order in which it goes ----
begin text live:host
{
  echo "at $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "now $(date +%s)"
  echo "uid $(id -u)"
  echo "self $$"
  echo "days $DAYS"
  echo "system $(uname -srm)"
  echo "ticks $(getconf CLK_TCK 2>/dev/null)"
  echo "uptime $(cat /proc/uptime 2>/dev/null)"
  sed -n 's/^PRETTY_NAME=/release /p' /etc/os-release 2>/dev/null
} | lines
if [ "$(id -u)" = 0 ]; then finish read ''; else finish partial 'not started as root: other accounts and most of the logs cannot be read'; fi

begin text live:processes
shut=0
for d in /proc/[0-9]*; do
  stat=$(clean < "$d/stat" 2>/dev/null) || continue
  [ -n "$stat" ] || continue
  if exe=$(readlink "$d/exe" 2>/dev/null | clean) && [ -n "$exe" ]; then :; elif [ -r "$d/maps" ]; then exe=; else shut=$((shut + 1)); exe='?'; fi
  echo "|P ${d#/proc/}"
  printf '|stat %s\n' "$stat"
  printf '|exe %s\n' "$exe"
  printf '|cmd %s\n' "$(clean < "$d/cmdline" 2>/dev/null)"
  printf '|uid %s\n' "$(sed -n 's/^Uid:[^0-9]*\([0-9]*\).*/\1/p' "$d/status" 2>/dev/null)"
  tr '\000\n' '\n ' < "$d/environ" 2>/dev/null | sed -n -e 's/^LD_PRELOAD=/|env &/p' -e 's/^LD_LIBRARY_PATH=/|env &/p' -e 's/^LD_AUDIT=/|env &/p' | tr '\001-\011\013-\037\177' ' '
  printf '|sockets %s\n' "$(ls -l "$d/fd" 2>/dev/null | sed -n 's/.*-> socket:\[\([0-9]*\)\]$/\1/p' | tr '\n' ' ')"
done
if [ "$shut" = 0 ]; then finish read ''; else finish partial "$shut process(es) did not show their program"; fi

for t in tcp tcp6 udp udp6; do
  begin text "live:$t"
  if [ -r "/proc/net/$t" ]; then lines < "/proc/net/$t"; finish read ''; else finish absent ''; fi
done
begin text live:modules
if [ -r /proc/modules ]; then lines < /proc/modules; finish read ''; else finish absent ''; fi
begin text live:sysmodules
for m in /sys/module/*/initstate; do [ -r "$m" ] && printf '%s\n' "$m"; done | sed 's,^/sys/module/,,; s,/initstate$,,' | lines
finish read ''
begin "$CODE" live:utmp
if [ -r /var/run/utmp ]; then coded < /var/run/utmp; finish read ''; else finish absent ''; fi

# ---- the logs ----
begin text file:/etc/timezone
if [ -r /etc/timezone ]; then clean < /etc/timezone | lines; finish read ''
else readlink /etc/localtime 2>/dev/null | sed -n 's,.*zoneinfo/,,p' | clean | lines; finish read 'from the link /etc/localtime'; fi
one_file /etc/hostname
each_file <<EOF
$(find /var/log -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' \) -mtime "-$((DAYS + 1))" 2>/dev/null | sort)
EOF
left=$(find /var/log -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' \) ! -mtime "-$((DAYS + 1))" 2>/dev/null | wc -l)
begin text live:journal
journal() {
  journalctl --no-pager -q -o short-iso --since "$DAYS days ago" -t sshd -t sshd-session -t sshd-auth -t sudo -t su -t useradd -t adduser -t usermod -t userdel -t passwd -t chpasswd -t gpasswd -t groupadd 2>/dev/null
}
if command -v journalctl >/dev/null 2>&1; then
  size=$(journal | wc -c)
  journal | tail -c "$MOST" | lines
  if [ "${size:-0}" -gt "$MOST" ]; then finish partial "the newest $MOST of $size bytes"; else finish read ''; fi
else finish absent 'there is no systemd journal here'; fi

# ---- what starts by itself, accounts, keys, histories ----
each_file <<EOF
$(find /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/at /etc/init.d /etc/rc.local /etc/rc.d/rc.local \
  /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zsh/zshrc /etc/ld.so.preload /etc/passwd ! -type d ! -name '.placeholder' 2>/dev/null | sort)
$(find /etc/systemd/system /etc/systemd/user /run/systemd/system /usr/local/lib/systemd /usr/lib/systemd/system /lib/systemd/system -type f \( -name '*.service' -o -name '*.timer' -o -name '*.conf' \) 2>/dev/null | sort)
EOF
each_file <<EOF
$({ cut -d: -f6 /etc/passwd 2>/dev/null; for h in /home/*; do printf '%s\n' "$h"; done; } | sort -u | while IFS= read -r h; do
  case "$h" in /root|/home/?*|/var/lib/?*) ;; *) continue ;; esac
  for n in .bash_history .zsh_history .sh_history .ash_history .ksh_history .history .bashrc .bash_profile .bash_login .profile .zshrc .ssh/authorized_keys .ssh/authorized_keys2; do
    if [ -e "$h/$n" ] || [ -L "$h/$n" ]; then printf '%s\n' "$h/$n"; fi
  done
  find "$h/.config/systemd/user" -type f 2>/dev/null
done)
EOF

# ---- programs that run with their owner's rights, on this file system only ----
begin text live:suid
find / -xdev -type f -perm -4000 2>/dev/null | sort | lines
finish read 'the root file system only'

begin text live:end
{ echo "odd_names $odd"; echo "older_logs $left"; } | lines
finish read ''
printf 'Z %s\n' "$count"
