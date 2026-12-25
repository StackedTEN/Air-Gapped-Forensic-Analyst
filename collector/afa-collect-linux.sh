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
#
# No here-documents: an older shell writes each of them to a file in /tmp.

VERSION=1.1.0
DAYS=${1:-30}
MOST=${2:-268435456}
case "$DAYS$MOST" in *[!0-9]*) echo "usage: sh afa-collect-linux.sh [days] > host.afa" >&2; exit 2 ;; esac
while case "$DAYS" in 0?*) true ;; *) false ;; esac; do DAYS=${DAYS#0}; done      # 08 would be an octal number
if [ -t 1 ]; then echo "Send the output to a file: sudo sh afa-collect-linux.sh > host.afa" >&2; exit 2; fi
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
NL='
'
if command -v base64 >/dev/null 2>&1; then CODE=base64; else CODE=hex; fi
FIND=$(command -v find 2>/dev/null)
AGES=$(date -r /etc/passwd +%s 2>/dev/null)          # can date tell a file's last change? Only asked when there is no find

begin() { printf 'S %s %s\n' "$1" "$2"; }
finish() { printf 'E %s %s\n' "$1" "$2"; }
lines() { awk '{ print "|" $0 }'; }
clean() { tr '\000-\037\177' ' '; }
coded() { if [ "$CODE" = base64 ]; then base64 | lines; else od -An -v -tx1 | lines; fi; }
newest() { tail -c "$1" < "$2"; }
whole() { cat < "$1"; }

# runs a reader through coded or lines. $bad is not empty when the reader failed
through() {
  how=$1; shift
  bad=$( { { "$@" || echo 1 >&3; } | "$how" >&4; } 3>&1 )
}

# one file, whole, or its newest part when it is too large. A link is named and not followed.
# The second argument is "home" for what an ordinary account can put there: less of it, and no second name of another file
one_file() {
  case "$1" in
    '//odd '*) begin text live:odd; echo "|${1#//odd }"; finish read ''; return ;;
    '//more '*) begin text live:more; printf '%s\n' "${1#//more }" | lines; finish read ''; return ;;
    /etc/shadow*|/etc/gshadow*|/proc/*|/sys/*|/dev/*|*/../*|[!/]*|*"$NL"*) return ;;
  esac
  if [ -L "$1" ]; then begin text "file:$1"; readlink "$1" | clean | lines; finish link 'a link, not followed'; return; fi
  [ -f "$1" ] || return
  most=$MOST
  if [ "$2" = home ]; then
    limit=1048576
    case "$1" in *history) limit=33554432 ;; esac
    if [ "$most" -gt "$limit" ]; then most=$limit; fi
    if [ "$(ls -ldn "$1" | awk '{ print $2; exit }')" != 1 ]; then begin text "file:$1"; finish denied 'it is a second name of another file, so it was not read'; return; fi
  fi
  if [ ! -r "$1" ]; then begin text "file:$1"; finish denied 'it may not be read'; return; fi
  size=$(wc -c < "$1"); size=${size##* }
  case "$1" in /var/log/[wb]tmp*) most=$((most / 384 * 384 + ${size:-0} % 384)) ;; esac         # whole records of 384 bytes
  begin "$CODE" "file:$1"
  if [ "${size:-0}" -gt "$most" ]; then through coded newest "$most" "$1"; said="the newest $most of $size bytes"
  else through coded whole "$1"; said=; fi
  if [ -n "$bad" ]; then finish partial 'it could not be read to its end'; elif [ -n "$said" ]; then finish partial "$said"; else finish read "$size bytes"; fi
}
each_file() { while IFS= read -r f; do one_file "$f" "$1"; done; }

# find, with every name on one line: a name with a line break in it could pass for two, so it is counted and left out
names() {
  if [ -z "$FIND" ]; then walk "$@"; return; fi
  find "$@" ! -path "*$NL*" | sort
  find "$@" -path "*$NL*" -exec sh -c 'echo "//odd $#"' sh {} +
}

# the same without find, which a small system may not have: the shell goes through the folders itself
older() { [ -n "$AGES" ] && [ $(($(date +%s) - $(date -r "$1" +%s))) -gt $(((DAYS + 1) * 86400)) ]; }
within() (
  for f in "$1"/* "$1"/.[!.]*; do
    case "$f" in *"$NL"*) echo '//odd 1'; continue ;; esac
    if [ -d "$f" ] && [ ! -L "$f" ]; then if [ "$2" = deep ]; then within "$f" deep; fi
    elif [ -e "$f" ] || [ -L "$f" ]; then printf '%s\n' "$f"; fi
  done
)
walk() {
  want=all; case "$*" in *'*.service'*) want=unit ;; *'auth.log*'*) want=log ;; esac
  for p in "$@"; do
    case "$p" in /*) ;; *) break ;; esac
    if [ -L "$p" ] || [ -f "$p" ]; then printf '%s\n' "$p"; elif [ "$want" = log ]; then within "$p" flat; elif [ -d "$p" ]; then within "$p" deep; fi
  done | while IFS= read -r f; do
    if [ "$want" = log ] && older "$f"; then continue; fi
    case "$want:${f##*/}" in unit:*.service|unit:*.timer|unit:*.conf|log:auth.log*|log:secure*|log:wtmp*|log:btmp*|all:*|*:'odd '*) printf '%s\n' "$f" ;; esac
  done | sort
}

# /etc/localtime as a copy names no zone. The first zone with the same content does
same_zone() {
  here=$(cksum < /etc/localtime)
  for z in UTC $(awk '!/^#/ { print $3 }' /usr/share/zoneinfo/zone1970.tab /usr/share/zoneinfo/zone.tab); do
    if [ -f "/usr/share/zoneinfo/$z" ] && [ "$(cksum < "/usr/share/zoneinfo/$z")" = "$here" ]; then echo "$z"; return; fi
  done
}

# ---- what is gone after a restart, in the order in which it goes ----
running() {
  shut=0
  for d in /proc/[0-9]*; do
    stat=$(clean < "$d/stat") || continue
    [ -n "$stat" ] || continue
    if exe=$(readlink "$d/exe" | clean) && [ -n "$exe" ]; then :; elif cat "$d/maps" > /dev/null; then exe=; else shut=$((shut + 1)); exe='?'; fi
    echo "|P ${d#/proc/}"
    printf '|stat %s\n' "$stat"
    printf '|exe %s\n' "$exe"
    case "$exe" in *' (deleted)') if [ -e "${exe% (deleted)}" ]; then echo '|there yes'; else echo '|there no'; fi ;; esac
    printf '|cmd %s\n' "$(head -c 65536 "$d/cmdline" | clean)"
    printf '|uid %s\n' "$(sed -n 's/^Uid:[^0-9]*\([0-9]*\).*/\1/p' "$d/status")"
    tr '\000\n' '\n ' < "$d/environ" | sed -n -e 's/^LD_PRELOAD=/|env &/p' -e 's/^LD_LIBRARY_PATH=/|env &/p' -e 's/^LD_AUDIT=/|env &/p' | cut -c 1-4000 | tr '\001-\011\013-\037\177' ' '
    ls -l "$d/fd" | sed -n 's/.*-> socket:\[\([0-9]*\)\]$/|sockets \1/p'
  done
  if [ "$shut" = 0 ]; then finish read ''; else finish partial "$shut process(es) did not show their program"; fi
}

journal() {
  journalctl --no-pager -q -o short-iso --since "$DAYS days ago" -t sshd -t sshd-session -t sshd-auth -t sudo -t su -t useradd -t adduser -t usermod -t userdel -t passwd -t chpasswd -t gpasswd -t groupadd
}
newest_journal() { journal | tail -c "$MOST"; }

# the files in one home folder that say something. A linked folder on the way is named and not followed
home() {
  for n in .ssh .config .config/systemd .config/systemd/user; do
    if [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi
  done
  for n in .bash_history .zsh_history .sh_history .ash_history .ksh_history .history .bashrc .bash_profile .bash_login .profile .zshrc; do
    if [ -e "$1/$n" ] || [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi
  done
  for n in authorized_keys authorized_keys2; do
    if [ ! -L "$1/.ssh" ] && { [ -e "$1/.ssh/$n" ] || [ -L "$1/.ssh/$n" ]; }; then printf '%s\n' "$1/.ssh/$n"; fi
  done
  if [ -d "$1/.config/systemd/user" ] && [ ! -L "$1/.config" ] && [ ! -L "$1/.config/systemd" ] && [ ! -L "$1/.config/systemd/user" ]; then
    names "$1/.config/systemd/user" \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.conf' \) |
      awk -v "home=$1" 'NR <= 100 || /^\/\/odd / { print; next } !more { more = 1; print "//more " home }'
  fi
}
homes() {
  echo /root                    # first: an account with a full home must not push it out
  { cut -d: -f6 /etc/passwd | sed 's,/*$,,'; for h in /home/*; do case "$h" in *"$NL"*) echo '//odd 1' ;; *) printf '%s\n' "$h" ;; esac; done; } | sort -u | grep -vx /root
}
files_at_home() {
  homes | while IFS= read -r h; do
    case "$h" in
      '//odd '*) printf '%s\n' "$h" ;;
      */../*|*/..|/proc|/proc/*|/sys|/sys/*|/dev|/dev/*|[!/]*) ;;
      *) home "$h" ;;
    esac
  done
}

main() {
  begin text live:host
  {
    echo "at $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
    echo "now $(date +%s)"
    echo "uid $(id -u)"
    echo "self $$"
    echo "days $DAYS"
    echo "system $(uname -srm)"
    echo "ticks $(getconf CLK_TCK)"
    echo "uptime $(cat /proc/uptime)"
    sed -n 's/^PRETTY_NAME=/release /p' /etc/os-release
    if [ ! -d /var/log/journal ]; then echo 'journal volatile'; fi
    if [ -z "$FIND" ]; then echo "find none${AGES:+ but ages}"; fi
    if [ ! -e /var/log/auth.log ] && [ ! -e /var/log/secure ] && [ -e /var/log/messages ]; then echo 'logins messages'; fi
  } | lines
  if [ "$(id -u)" = 0 ]; then finish read ''; else finish partial 'not started as root: other accounts and most of the logs cannot be read'; fi

  begin text live:processes
  running
  for t in tcp tcp6 udp udp6; do
    begin text "live:$t"
    if [ -r "/proc/net/$t" ]; then lines < "/proc/net/$t"; finish read ''; else finish absent ''; fi
  done
  begin text live:modules
  if [ -r /proc/modules ]; then lines < /proc/modules; finish read ''; else finish absent ''; fi
  begin text live:sysmodules
  for m in /sys/module/*/initstate; do if [ -r "$m" ]; then printf '%s\n' "$m"; fi; done | sed 's,^/sys/module/,,; s,/initstate$,,' | lines
  finish read ''

  # ---- the logs ----
  begin text file:/etc/timezone
  if [ -r /etc/timezone ]; then clean < /etc/timezone | lines; finish read ''
  elif [ ! -e /etc/localtime ] && [ ! -L /etc/localtime ]; then echo '|UTC'; finish read 'no zone is set on this host, which means UTC'
  elif [ ! -L /etc/localtime ]; then same_zone | lines; finish read 'the zone whose rules are the same as in /etc/localtime'
  else readlink /etc/localtime | sed -n 's,.*zoneinfo//*,,p' | clean | lines; finish read 'from the link /etc/localtime'; fi
  one_file /etc/hostname
  names /var/log -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' \) -mtime "-$((DAYS + 1))" | each_file
  if [ -z "$FIND" ]; then left=$(within /var/log flat | while IFS= read -r f; do case "${f##*/}" in auth.log*|secure*|wtmp*|btmp*) if older "$f"; then echo; fi ;; esac; done | wc -l)
  else left=$(find /var/log -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' \) ! -mtime "-$((DAYS + 1))" | wc -l); fi
  begin text live:journal
  if command -v journalctl > /dev/null; then
    size=$(journal | wc -c)
    through lines newest_journal
    if [ "${size:-0}" -gt "$MOST" ]; then finish partial "the newest $MOST of $size bytes"; elif journalctl --no-pager -q -n 1 > /dev/null; then finish read ''; else finish partial 'journalctl failed'; fi
  else finish absent 'there is no systemd journal here'; fi

  # ---- what starts by itself, accounts, keys, histories ----
  names /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/at /etc/init.d /etc/rc.d/init.d /etc/rc.local /etc/rc.d/rc.local \
    /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zsh/zshrc /etc/ld.so.preload /etc/passwd ! -type d ! -name '.placeholder' | each_file
  lib=/lib/systemd/system
  if [ -L /lib ]; then lib=; fi                # one folder with two names
  names /etc/systemd/system /etc/systemd/user /run/systemd/system /usr/local/lib/systemd /usr/lib/systemd/system $lib \( -type f -o -type l \) \( -name '*.service' -o -name '*.timer' -o -name '*.conf' \) | each_file
  # ---- programs that run with their owner's rights ----
  begin text live:suid
  if [ -z "$FIND" ]; then
    for d in /tmp /var/tmp /dev/shm /home /root /opt /usr/local /usr/bin /usr/sbin; do within "$d" deep; done | while IFS= read -r f; do if [ -u "$f" ] && [ ! -L "$f" ]; then printf '%s\n' "$f"; fi; done | sort | lines
    finish partial 'this host has no find, so only the folders of programs, homes and temporary files were searched'
  else
  for m in / /tmp /var/tmp /dev/shm /home /run /var /opt /srv; do
    if [ "$m" = / ] || awk -v "m=$m" '$2 == m { found = 1 } END { exit !found }' /proc/mounts; then      # once for each file system
      find "$m" -xdev -type f -perm -4000 \( -path "*$NL*" -exec sh -c 'echo "//odd $#"' sh {} + -o ! -path "*$NL*" -print \)
    fi
  done | sort | lines
  finish read 'the root file system and the folders where files are usually written; other file systems were not searched'
  fi

  # ---- the homes come last: an ordinary account can fill its own ----
  files_at_home | each_file home

  begin text live:end
  echo "|older_logs $left"
  finish read ''
}

printf 'AFA-LINUX 1 %s\n' "$VERSION"
exec 2>/dev/null          # processes end while they are read; what could not be read is in the states
main 4>&1 | awk '{ print } /^S / { n++ } /^S text live:end$/ { whole = 1 } END { if (whole) print "Z " n }'
