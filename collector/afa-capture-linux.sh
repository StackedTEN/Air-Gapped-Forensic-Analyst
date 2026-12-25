#!/bin/sh
# Captures the memory of this Linux host with a tool that you bring, and then collects the host. Run it on the host itself, as root.
#
#   sudo sh afa-capture-linux.sh /mnt/usb/avml <SHA-256 of avml> /mnt/usb/web-01.lime > /mnt/usb/web-01.afa
#   sudo sh afa-capture-linux.sh /mnt/usb/avml <SHA-256 of avml> /srv/web-01.lime on-host-disk > /srv/web-01.afa
#
# The tool is started as "<tool> <image file>", which is how AVML (Microsoft, MIT licence) wants it. AFA brings and downloads no such
# tool, and builds and loads no kernel module. What the tool does in the kernel is the tool's.
#
# The image holds everything that was in memory: passwords, keys, other people's data. It is never part of the collection. The
# collection names its place, its size and its SHA-256.
#
# Before the tool runs: its SHA-256 has to be the one you gave, and exactly the file that was checked is started. The place for the
# image has to be new and large enough. A disk of this host needs the fourth word, because writing there can overwrite deleted
# evidence. When the kernel or a security product refuses, that is written down, and nothing is switched off to get around it.
#
# afa-collect-linux.sh has to lie beside this file. Whatever stands behind the fourth word goes to it, for example the days: "... no 90".

VERSION=1.0.0
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; HOME=/nonexistent; export LC_ALL PATH HOME
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT
say() { printf '%s\n' "$1" >&9; }
NL='
'
exec 9>&2
if [ $# -lt 3 ]; then say "usage: sudo sh afa-capture-linux.sh <tool> <its SHA-256> <image file> [on-host-disk|no] [days] > host.afa"; exit 2; fi
if [ -t 1 ]; then say "Send the output to a file: ... > host.afa"; exit 2; fi
tool=$1; want=$(printf '%s' "$2" | tr 'A-F' 'a-f'); image=$3; own=${4:-no}
case "$image" in /*) ;; *) image=$PWD/$image ;; esac
if [ $# -gt 4 ]; then shift 4; else shift $#; fi
collector=$(dirname "$0")/afa-collect-linux.sh
if [ ! -f "$collector" ]; then say "afa-collect-linux.sh does not lie beside this file"; exit 2; fi
case "$own" in on-host-disk|no) ;; *) say "the fourth word is on-host-disk or no"; exit 2 ;; esac
case "$want" in *[!0-9a-f]*) want=bad ;; esac
if [ "${#want}" != 64 ]; then say "the SHA-256 has 64 characters, 0 to 9 and a to f"; exit 2; fi

plain() { tr '\000-\037\177' ' ' | cut -c "1-${1:-300}"; }
row() { printf '|%s %s\n' "$1" "$(printf '%s' "$2" | plain)"; }
modules() { awk '{ print $1 }' /proc/modules | sort; }

# what kind of place it is. Whatever cannot be told is the host's own disk
kind_of() {
  line=$(df -P "$1" | awk 'NR == 2')
  device=${line%% *}
  type=$(awk -v "m=$(printf '%s\n' "$line" | awk '{ for (i = 6; i <= NF; i++) printf "%s%s", (i > 6 ? " " : ""), $i }')" '{ gsub(/\\040/, " ", $2) } $2 == m { t = $3 } END { print t }' /proc/mounts)
  case "$type" in
    tmpfs|ramfs|devtmpfs) echo memory; return ;;
    nfs|nfs4|cifs|smb3|smbfs|fuse.sshfs|9p|ceph|glusterfs|fuse.glusterfs) echo share; return ;;
  esac
  name=$(basename "$(readlink -f "$device")")
  real=$(readlink -f "/sys/class/block/$name")
  case "$real" in */usb[0-9]*/*) echo external; return ;; esac
  echo own
}

capture() {
  row way "a tool that the operator brought"
  row started_at "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  row tool "$tool"
  row image "$image"
  row lockdown "$(cat /sys/kernel/security/lockdown)"
  if [ "$(id -u)" != 0 ]; then row state refused; row detail "not started as root"; return; fi
  if [ -L "$tool" ] || [ ! -f "$tool" ]; then row state refused; row detail "the tool is no plain file"; return; fi
  # held open: what is hashed is what is started, whatever happens to its name in between
  exec 5< "$tool"
  have=$(sha256sum /proc/self/fd/5 | cut -d' ' -f1)
  row sha256 "$have"; row expected "$want"
  if [ "$have" != "$want" ]; then row state refused; row detail "the SHA-256 of the tool is not the one that was given"; return; fi
  dir=$(dirname "$image")
  if [ -e "$image" ] || [ -L "$image" ]; then row state refused; row detail "there is a file of that name already, and nothing is written over"; return; fi
  if [ ! -d "$dir" ]; then row state refused; row detail "there is no such folder"; return; fi
  kind=$(kind_of "$dir"); row place_kind "$kind"
  if [ "$kind" = memory ]; then row state refused; row detail "that folder lies in memory itself"; return; fi
  if [ "$kind" = own ] && [ "$own" != on-host-disk ]; then row state refused; row detail "that is a disk of this host, or it cannot be told, and the word on-host-disk was not given"; return; fi
  need=$(awk '/^MemTotal:/ { print $2 }' /proc/meminfo); room=$(df -Pk "$dir" | awk 'NR == 2 { print $(NF - 2) }')
  row memory_kb "$need"; row free_kb "$room"
  if [ "${room:-0}" -lt $((${need:-0} + need / 20)) ]; then row state refused; row detail "there is not enough room for an image as large as the memory"; return; fi
  before=$(modules)
  say "Capturing the memory of this host. That can take many minutes."
  said=$({ /proc/self/fd/5 "$image" 2>&1 < /dev/null; echo "afa-exit $?"; } | tail -c 2000)
  code=${said##*afa-exit }; row exit_code "$code"
  row said "${said%afa-exit *}"
  exec 5<&-
  row finished_at "$(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  after=$(modules)
  printf '%s\n' "$after" | while IFS= read -r m; do case "$NL$before$NL" in *"$NL$m$NL"*) ;; *) row module_left "$m" ;; esac; done
  if [ -f "$image" ] && [ -s "$image" ]; then
    say "Taking the SHA-256 of the image."
    row size "$(wc -c < "$image" | tr -d ' ')"
    row image_sha256 "$(sha256sum "$image" | cut -d' ' -f1)"
    if [ "$code" = 0 ]; then row state captured; else row state incomplete; row detail "the tool ended with the code $code"; fi
  else row state failed; row detail "the tool wrote no image"; fi
}

exec 2> /dev/null            # what is said to the person goes on; what the commands complain about is in the states
taken=$(capture)
say "$(printf '%s\n' "$taken" | sed -n -e 's/^|state /The capture: /p' -e 's/^|detail /  /p')"
say "Collecting this host."
sh "$collector" "$@" | {
  IFS= read -r first; printf '%s\n' "$first"
  printf 'S text live:capture\n%s\nE read afa-capture-linux %s\n' "$taken" "$VERSION"
  cat
} | awk '/^Z [0-9]+$/ { print "Z " $2 + 1; next } { print }'
