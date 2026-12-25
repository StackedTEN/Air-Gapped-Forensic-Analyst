#!/bin/sh
# AFA's own collector for a Linux host. One POSIX shell script that needs nothing installed.
#
#   sudo sh afa-collect-linux.sh > web-01.afa          the last 30 days of the logs
#   sudo sh afa-collect-linux.sh 90 > web-01.afa       the last 90
#   sudo sh afa-collect-linux.sh 30 268435456 maps > web-01.afa       also what each program has mapped as code
#   sudo sh afa-collect-linux.sh 30 268435456 code > web-01.afa       the same, and code that was changed is read
#
#   sudo sh afa-collect-linux.sh 30 268435456 none packages > web-01.afa       also: were the programs of packages changed?
#
# The second number is the most bytes of one log. The memory checks are off unless one of the two words is there. So is the
# last one, because it reads every program on the host, and that can wipe the times at which they were last used.
#
# It only reads. Everything goes to standard output as one stream, so nothing is written on the host,
# unless you send the output to a file there. It installs nothing, starts no service, changes no setting,
# contacts no machine, and attaches to no process. Reading a file can update its access time, as with any
# program that reads it.
#
# Only the word "code" makes it read the memory of programs, through /proc/<pid>/mem, which neither stops nor
# changes them: pages that can be executed and not written, when the kernel says that they are no longer the
# file's, and the first 4 bytes of executable memory without a file. Neither where that memory is data, as in a heap,
# in a stack, or in a program for which the kernel makes everything executable. What it writes down is where, how much, and
# one word about it. No byte of it leaves the host.
#
# Never read: /etc/shadow, private keys, tokens, and the environment of a process, except for the three
# variables that load code into it (LD_PRELOAD, LD_LIBRARY_PATH, LD_AUDIT).
#
# The stream: "AFA-LINUX 1 <version>", then sections. A section is "S <encoding> <name>", its lines, each
# behind a "|", so that nothing read from the host can look like the stream's own lines, and "E <state>
# <detail>". The last line is "Z <number of sections>": without it the stream was cut off.
#
# No here-documents: an older shell writes each of them to a file in /tmp.

VERSION=1.4.0
DAYS=${1:-30}
MOST=${2:-268435456}
MEMORY=${3:-none}
PACKAGES=${4:-none}
SECONDS_FOR_MEMORY=300
case "$DAYS$MOST" in *[!0-9]*) echo "usage: sh afa-collect-linux.sh [days] > host.afa" >&2; exit 2 ;; esac
case "$MEMORY" in none|maps|code) ;; *) echo "the memory checks are called maps or code" >&2; exit 2 ;; esac
case "$PACKAGES" in none|packages) ;; *) echo "the last word can only be packages" >&2; exit 2 ;; esac
while case "$DAYS" in 0?*) true ;; *) false ;; esac; do DAYS=${DAYS#0}; done      # 08 would be an octal number
if [ -t 1 ]; then echo "Send the output to a file: sudo sh afa-collect-linux.sh > host.afa" >&2; exit 2; fi
unset LD_PRELOAD LD_LIBRARY_PATH LD_AUDIT XDG_CONFIG_HOME RPM_CONFIGDIR DPKG_ROOT DPKG_ADMINDIR
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; HOME=/nonexistent; export LC_ALL PATH HOME      # no home: rpm would obey settings in it, and they can run commands
NL='
'
if command -v base64 >/dev/null 2>&1; then CODE=base64; else CODE=hex; fi
FIND=$(command -v find 2>/dev/null)
# a program can make whoever reads its command line wait. An older BusyBox writes the seconds in its own way
if timeout 5 true 2>/dev/null; then WAIT=timeout; elif timeout -t 5 true 2>/dev/null; then WAIT='timeout -t'; else WAIT=; fi
waits() { if [ -n "$WAIT" ]; then $WAIT "$@"; else shift; "$@"; fi; }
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
# only the lines that are read later, each behind its number: messages and the audit log also hold what other programs say
picks() {
  { case "$2" in *.gz) gzip -dc < "$2" ;; *.xz) xz -dc < "$2" ;; *.bz2) bzip2 -dc < "$2" ;; *) cat < "$2" ;; esac || echo 1 >&3; } | case "$1" in
    audit) awk '
      function id() { return match($0, /audit\([0-9.:]+\)/) ? substr($0, RSTART, RLENGTH) : "" }
      /^(node=[^ ]+ )?type=SYSCALL / { if (++n > 500) { split("", held); n = 0 }; held[id()] = NR ":" $0; next }
      /^(node=[^ ]+ )?type=(EXECVE|KERN_MODULE) / { i = id(); if (i in held) { print held[i]; delete held[i] }; print NR ":" $0; next }
      /^(node=[^ ]+ )?type=(USER_LOGIN|USER_CMD|USER_CHAUTHTOK|ADD_USER|DEL_USER|USER_MGMT|GRP_MGMT|ADD_GROUP|DEL_GROUP|CONFIG_CHANGE|DAEMON_START|DAEMON_END|DAEMON_ABORT|MAC_STATUS) / { print NR ":" $0 }
      NR == 1 { print "1:" when($0) } { last = $0 } END { if (NR > 1) print NR ":" when(last) }
      function when(l) { sub(/\): .*/, "):", l); sub(/type=[A-Z_0-9]+/, "type=REACH", l); return l }' ;;
    *) awk '/^(<[0-9]+>)?([0-9][0-9][0-9][0-9]-[0-9T:.Z+-]+|[A-Z][a-z][a-z]  ?[0-9]+ [0-9:]+) [^ ]+ (sshd|sshd-session|sshd-auth|sudo|su|useradd|adduser|usermod|userdel|passwd|chpasswd|gpasswd|groupadd)(\[[0-9]+\])?: / { print NR ":" $0 }' ;;
  esac
}
newest_picks() { picks "$1" "$2" | tail -c "$MOST"; }
linked() { begin text "picked:$1"; readlink "$1" | clean | lines; finish link 'a link, not followed'; }
picked() {
  while IFS= read -r f; do
    case "$f" in '//odd '*) one_file "$f"; continue ;; esac
    if [ -L "$f" ]; then linked "$f"; continue; elif [ ! -f "$f" ]; then continue; fi
    begin text "picked:$f"
    case "$f" in *.gz) un=gzip ;; *.xz) un=xz ;; *.bz2) un=bzip2 ;; *.zst|*.lz4) un=none ;; *) un=cat ;; esac
    if [ ! -r "$f" ]; then finish denied 'it may not be read'; elif ! command -v "$un" > /dev/null; then finish denied 'this host has nothing here that unpacks it'
    else size=$(picks "$1" "$f" 3> /dev/null | wc -c); through lines newest_picks "$1" "$f"
      if [ "${size:-0}" -gt "$MOST" ]; then finish partial "the newest $MOST of $size bytes of the lines that are read"; elif [ -n "$bad" ]; then finish partial 'it could not be read to its end'; else finish read ''; fi; fi
  done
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
  want=all; case "$*" in *'*.service'*) want=unit ;; *'auth.log*'*) want=log ;; *'messages*'*) want=messages ;; *'audit.log*'*) want=audit ;; esac
  for p in "$@"; do
    case "$p" in /*) ;; *) break ;; esac
    if [ -L "$p" ] || [ -f "$p" ]; then printf '%s\n' "$p"; elif [ "$want" != all ] && [ "$want" != unit ]; then within "$p" flat; elif [ -d "$p" ]; then within "$p" deep; fi
  done | while IFS= read -r f; do
    case "$want" in log|messages|audit) if older "$f"; then continue; fi ;; esac
    case "$want:${f##*/}" in unit:*.service|unit:*.timer|unit:*.conf|log:auth.log*|log:secure*|log:wtmp*|log:btmp*|messages:messages*|audit:audit.log*|all:*|*:'odd '*) printf '%s\n' "$f" ;; esac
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
    # only the forms that the container programs give. An account can make folders below user.slice and call them what it likes
    sed -n -E -e '/user\.slice/d' -e 's,.*(docker-|/docker/|libpod-|cri-containerd-|crio-|/kubepods[^:]*/)([0-9a-f]{64}).*,|box \2,p' -e 's,.*/(lxc\.payload\.|lxc/)([A-Za-z0-9._-]{1\,64}).*,|box \2,p' "$d/cgroup" | head -n 1
    case "$exe" in *' (deleted)') if [ -e "${exe% (deleted)}" ]; then echo '|there yes'; else echo '|there no'; fi ;; esac
    printf '|cmd %s\n' "$(waits 5 head -c 65536 "$d/cmdline" | clean)"
    printf '|uid %s\n' "$(sed -n 's/^Uid:[^0-9]*\([0-9]*\).*/\1/p' "$d/status")"
    waits 5 tr '\000\n' '\n ' < "$d/environ" | sed -n -e 's/^LD_PRELOAD=/|env &/p' -e 's/^LD_LIBRARY_PATH=/|env &/p' -e 's/^LD_AUDIT=/|env &/p' | cut -c 1-4000 | tr '\001-\011\013-\037\177' ' '
    ls -l "$d/fd" | sed -n 's/.*-> socket:\[\([0-9]*\)\]$/|sockets \1/p'
  done
  if [ "$shut" = 0 ]; then finish read ''; else finish partial "$shut process(es) did not show their program"; fi
}

# ---- the memory checks, only when they were asked for ----
# What every program has mapped as code, from the kernel's own list (smaps). A line that begins with T, X or F goes through the
# shell once more. On a program with very much memory that list takes long and holds the program up, so the short one is read.
# all: 1 when the stack may be executed, 2 when everything may be that can be read. Such memory is data, so it is not read
mapped() {
  for d in /proc/[0-9]*; do
    stat=; pages=; can=; big=0; list=smaps
    read -r stat < "$d/stat"; read -r l pages l < "$d/statm"; read -r can < "$d/personality"
    if [ -z "$stat" ]; then continue; fi
    if [ $((${pages:-0} * (PAGE / 1024))) -gt 8388608 ]; then big=1; list=maps; fi
    printf '@ %s %s %s %s\n' "${d#/proc/}" "${can:--}" "$big" "$stat"
    waits 20 cat "$d/$list" || echo '@refused'          # read by cat: an awk may end altogether when a process ends under it
  done | awk -v "page=$PAGE" '
    function number(p) { if (!(p in seen)) { seen[p] = ++files; print "F " files " " p }; return seen[p] }
    function done_with() { if (at != "" && (own > 0 || large)) { if (++t <= 300) kept[t] = at " " (large ? "-" : int(own * 1024 / page)) " " t }; at = "" }
    function end(i) {
      if (pid == "") return
      done_with()
      if (!rows) { if (s[1] == "Z" && s[18] > 1) print "|L " pid " " s[2] " " s[20] " " s[18]; return }
      print "|P " pid " " s[2] " " s[20] " " all
      if (list != "") print "|f" list
      for (i = 1; i <= x && i <= 200; i++) print "X " all " " region[i]
      for (i = 1; i <= t && i <= 300; i++) print "T " all " " kept[i]
      if (x > 200 || t > 300) print "|more " (x > 200 ? x - 200 : 0) + (t > 300 ? t - 300 : 0)
    }
    /^@refused/ { denied++; if (!rows) pid = ""; next }
    /^@ / {
      end(); pid = $2; large = $4; all = 0
      if (substr($3, 3, 1) ~ /[4-7c-f]/) all = 2
      l = $0; sub(/.*\) /, "", l); split(l, s, " ")
      at = list = beside = before = ""; rows = t = x = bare = 0; split("", had); split("", region); next
    }
    { l = $0 }
    {
      if (l ~ /^[0-9a-f]+-[0-9a-f]+ /) {
        done_with(); rows++; own = 0; split(l, a, " "); split(a[1], ends, "-")
        p = l; sub(/^[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ +[^ ]+ */, "", p)
        # a heap or a stack that was cut in pieces keeps its name on one of them only: what lies against it belongs to it
        if (ends[1] != before) { beside = ""; bare = x + 1 }
        before = ends[2]
        if (p == "[heap]" || p ~ /^\[stack/) {
          for (i = bare; i <= x && i <= 200; i++) region[i] = region[i] p " part"
          beside = p " part"
          if (p != "[heap]" && a[2] ~ /x/ && !all) all = 1
        } else if (p != "") { beside = ""; bare = x + 1 }
        else if (beside != "") p = beside
        if (a[2] !~ /x/) next
        if (p ~ /^\[(vdso|vsyscall|vectors|sigpage)\]/) next
        if (p ~ /^\[uprobes/) { probed++; next }
        if (p ~ /^\// && p !~ /^\/dev\/zero|^\/SYSV|^\/anon_hugepage/) {
          n = number(p)
          if (!(n in had)) { had[n] = 1; list = list " " n }
          if (a[2] !~ /w/) { if (p !~ /^\/dev\// || p ~ /^\/dev\/shm\//) at = pid " " a[1] " " a[3] " " n; next }
        }
        if (++x <= 200) region[x] = pid " " a[1] " " a[2] " " p
      } else if (at != "" && l ~ /^(Anonymous|Swap):/) { split(l, b, " "); own += b[2] }
    }
    END { end(); print "|probed " probed + 0; print "|refused " denied + 0; print "|whole" }'
}
late() { [ $(($(date +%s) - BEGAN)) -gt "$SECONDS_FOR_MEMORY" ]; }
still() { grep -c "^$2 $3" "/proc/$1/maps"; }

# the first 4 bytes of executable memory without a file: is it a program? Not where that memory is data: beside a heap or a
# stack, or in a program that may execute its stack
marked() {
  b=-
  case "$5" in /dev/zero*|/SYSV*|/anon_hugepage*) file= ;; '[heap]'*|'[stack'*|/*) file=1 ;; *) file= ;; esac
  case "$1$file" in
    0) if [ "$MEMORY" != code ]; then :; elif late; then b=late
      else
        b=$(waits 5 dd "if=/proc/$2/mem" bs=4 skip=$((0x${3%-*} / 4)) count=1 | od -An -v -tx1)
        if [ "$(still "$2" "$3" "$4")" != 1 ]; then b=gone; fi
        case "$b" in *'7f 45 4c 46'*) b=program ;; *'00 00 00 00'*) b=empty ;; gone) ;; '') b=unread ;; *) b=other ;; esac
      fi ;;
  esac
  printf '|X %s %s %s %s\n' "$3" "$4" "$b" "$5"
}

# code of a file: which of its pages are the program's own copy (pagemap: there or swapped out, and not a page of the file).
# all, process, place, offset, file, pages that smaps told of, how many such pieces of this program came before
changed() {
  if [ "$1" = 2 ]; then why=data; elif late; then why=late; elif [ "$7" -gt 20 ]; then why=limit; elif [ -n "$TURNED" ]; then why=unread; else why=; fi
  if [ -z "$why" ]; then
    first=$((0x${3%-*} / PAGE)); count=$((0x${3#*-} / PAGE - first))
    runs=$(waits 20 dd "if=/proc/$2/pagemap" bs=8 skip="$first" count="$count" | od -An -v -tx1 | awk '
      BEGIN { i = 0 }
      function one(b) { if (b ~ /^[48c]/) { if (n && n < 64) n++; else { if (n) print from, n; from = i; n = 1 } } else if (n) { print from, n; n = 0 }; i++ }
      NF >= 8 { one($8) } NF >= 16 { one($16) } END { if (n) print from, n; if (i) print "end" }')
    case "$runs" in end) if [ "$6" = - ]; then return; fi; why=unread ;; *end) runs=${runs%end} ;; *) why=unread ;; esac
  fi
  if [ -n "$why" ]; then printf '|T %s %s %s\n|D %s\n' "$3" "$5" "${6#-}" "$why"; return; fi
  printf '%s\n' "$runs" | awk -v "at=$3 $5" '{ n += $2 } END { print "|T " at " " n }'
  if [ "$MEMORY" = code ]; then printf '%s\n' "$runs" | awk 'NF && ++n <= 40 { print } n == 41 { print "over"; exit }' | while read -r from n; do
    if [ "$from" = over ]; then echo '|D limit'; break; elif late; then echo '|D late'; break; fi
    compared "$2" "$3" $((0x$4 / PAGE + from)) "$from" "$n"
  done; fi
}
# the program's copy beside the same part of its file. The link in map_files leads to the very file that was mapped
compared() {
  link=/proc/$1/map_files/$(printf '%x-%x' $((0x${2%-*})) $((0x${2#*-})))
  {
    waits 5 dd "if=/proc/$1/mem" bs="$PAGE" skip=$((0x${2%-*} / PAGE + $4)) count="$5" | od -An -v -tx1
    echo =
    waits 5 dd "if=$link" bs="$PAGE" skip="$3" count="$5" | od -An -v -tx1
    echo =
    still "$1" "$2" r-x
  } | awk -v "from=$(($4 * PAGE))" -v "arm=$ARM" '
    function byte(k,   q) { split(m[int(k / 16) + 1], q, " "); return q[k % 16 + 1] }
    function tell(   k, w) {
      w = "other"
      if (arm) { k = begin - begin % 4; if (byte(k + 3) == "d4" && byte(k + 2) ~ /^[23]/ && last < k + 4) w = "breakpoint"; else if (byte(k + 3) ~ /^1[4-7]$/ || byte(k + 3) byte(k + 2) == "d61f") w = "jump" }
      else if (byte(begin) == "cc" && last == begin) w = "breakpoint"
      else if (byte(begin) ~ /^e[9b]$/ || byte(begin) byte(begin + 1) == "ff25" || byte(begin) byte(begin + 1) == "48b8" && byte(begin + 10) byte(begin + 11) == "ffe0") w = "jump"
      if (++told <= 40) print "|D " from + begin " " last - begin + 1 " " bytes " " w
    }
    /^=/ { part++; next }
    part == 0 { m[++n] = $0 } part == 1 { f[++k] = $0 } part == 2 { there = $1 }
    END {
      if (!n || !k || there != 1) { print "|D unread"; exit }
      for (i = 1; i <= n; i++) if (m[i] != f[i]) {
        split(m[i], a, " "); split(f[i], b, " ")
        for (j = 1; j <= 16; j++) if (a[j] != (b[j] == "" ? "00" : b[j])) {
          at = (i - 1) * 16 + j - 1
          if (bytes && at - last <= 8) bytes++; else { if (bytes) tell(); begin = at; bytes = 1 }
          last = at
        }
      }
      if (bytes) tell(); else print "|D same"
      if (told > 40) print "|D more " told - 40
    }'
}
memory() {
  PAGE=$(getconf PAGESIZE); PAGE=${PAGE:-$(awk '/^KernelPageSize:/ { print $2 * 1024; exit }' /proc/self/smaps)}; PAGE=${PAGE:-4096}; BEGAN=$(date +%s); ARM=
  TURNED=; case "$(printf '\001\000' | od -An -tx2)" in *0001*) ;; *) TURNED=1 ;; esac          # the other byte order: pagemap would be read wrongly
  case "$(uname -m)" in aarch64*|arm64*) ARM=1 ;; esac
  echo "|asked $MEMORY"
  mapped | while IFS= read -r l; do
    case "$l" in
      'T '*) changed ${l#T } ;;                 # numbers and places only
      'F '*) printf '|%s\n' "$l"
        case "$l" in *' /memfd:'*) ;; *' (deleted)') p=${l#F }; p=${p#* }; if [ ! -e "$p" ] && [ ! -e "${p% (deleted)}" ]; then p=${l#F }; echo "|gone ${p%% *}"; fi ;; esac ;;
      'X '*) l=${l#X }; all=${l%% *}; l=${l#* }; pid=${l%% *}; l=${l#* }; at=${l%% *}; l=${l#* }; marked "$all" "$pid" "$at" "${l%% *}" "${l#* }" ;;
      *) printf '%s\n' "$l" ;;
    esac
  done
}

# who is logged in, from systemd's own notes. Only these fields
sessions() {
  for f in /run/systemd/sessions/*; do
    case "$f" in *.ref) continue ;; esac
    if [ -f "$f" ] && [ ! -L "$f" ]; then echo "session ${f##*/}"; grep -E '^(USER|ACTIVE|STATE|REMOTE|REMOTE_HOST|REMOTE_USER|TTY|SERVICE|TYPE|CLASS|REALTIME|LEADER)=' "$f" | cut -c 1-300; fi
  done
}

# containers by name. Their settings hold passwords, so single fields are taken out here and nothing else is
field() { sed -n "s,.*\"$1\":\"\($2[^\"\\]*\)\".*,\1,p" "$3" | head -n 1 | clean | cut -c 1-300; }
containers() {
  root=$(sed -n 's,.*"data-root"[^"]*"\(/[^"]*\)".*,\1,p' /etc/docker/daemon.json | head -n 1); root=${root:-/var/lib/docker}
  for d in "$root"/containers/*/; do
    f=${d}config.v2.json; h=${d}hostconfig.json; id=${d%/}; id=${id##*/}
    if [ ! -f "$f" ]; then continue; fi
    echo "box docker $id"
    printf 'name %s\n' "$(field Name / "$f")"
    printf 'image %s\n' "$(awk '{ s = substr($0, index($0, "\"Config\":{")); i = index(s, "\"Image\":\""); if (i) { s = substr(s, i + 9); print substr(s, 1, index(s, "\"") - 1) } }' "$f" | head -n 1 | clean | cut -c 1-300)"
    printf 'started %s\n' "$(field StartedAt '' "$f")"
    if grep -q '"Running":true' "$f"; then echo 'running yes'; fi
    if grep -q '"Privileged":true' "$h"; then echo 'privileged yes'; fi
    if grep -q '"PidMode":"host"' "$h"; then echo 'sees every process'; fi
    sed -n 's,.*"CapAdd":\[\([^]]*\)\].*,\1,p' "$h" | tr -d '"' | tr '\054' '\n' | sed -n -E 's/^(CAP_)?(ALL|SYS_ADMIN|SYS_MODULE|SYS_PTRACE|SYS_RAWIO|DAC_READ_SEARCH)$/may \2/p'
    tr '{' '\n' < "$f" | sed -n -E 's,^"Source":"(/|/(boot|dev|etc|home|proc|root|run|usr|var|var/lib|var/run|var/lib/docker|var/lib/kubelet|(var/)?run/(docker|containerd/containerd|podman/podman)\.sock))/*"\,"Destination":"[^"]*"\,"RW":(true|false).*,host \5 \1,p'
  done
  # Kubernetes names its containers in the names of their log files
  for f in /var/log/containers/*.log; do if [ -e "$f" ] || [ -L "$f" ]; then printf 'pod %s\n' "${f##*/}"; fi; done | head -n 1000
  # Podman, for root
  f=/var/lib/containers/storage/overlay-containers/containers.json
  if [ -f "$f" ]; then tr '{' '\n' < "$f" | sed -n 's,^"id":"\([0-9a-f]\{64\}\)"\,"names":\["\([^"\\]*\)".*,podman \1 \2,p' | clean_lines; fi
}
clean_lines() { tr '\000-\011\013-\037\177' ' '; }

# the names of the installed packages, where the package manager's own list only has to be read
installed() {
  if [ -r /var/lib/dpkg/status ]; then awk '/^Package: / { p = $2 } /^Status: .* installed$/ && p != "" { print p; p = "" }' /var/lib/dpkg/status
  elif [ -r /lib/apk/db/installed ]; then sed -n 's/^P://p' /lib/apk/db/installed
  else waits 60 rpm -qa --qf '%{NAME}\n'; fi
}
# were the programs of installed packages changed? By the package manager's own check, which only reads. rpm writes into its own
# folder even when it is only asked, except for the kind of database that SUSE has
packages() {
  if [ -d /var/lib/dpkg/info ]; then set -- dpkg --verify; else set -- rpm -Va --noscripts --nodeps --nomtime --nouser --nogroup --nomode; fi
  { if [ "$1" = rpm ]; then echo "packages $(waits 60 rpm -qa | wc -l)" | tr -s " "; fi; waits 900 "$@" 2>&1; echo "status $?"; } | awk '
    /^status / { if (!wrong && ($2 < 2 || rpm && $2 < 124)) print "|ended"; next }
    /^(dpkg: )?(unrecoverable fatal )?error/ { wrong = 1; print "|error " substr($0, 1, 300); next }
    /^packages [0-9]+$/ { if ($2 == 0) { wrong = 1; print "|error rpm knows no package here" }; next }
    /^missing/ && / \/(usr\/)?s?bin\// { print "|" $0 }
    /^..5/ && !/^.......... ? ?[cdg] / { print "|" $0 }' "rpm=${1%dpkg}"  -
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
    if [ ! -e /var/log/auth.log ] && [ ! -e /var/log/secure ] && [ -e /var/log/messages ]; then echo 'logins from-messages'; fi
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

  if [ -f /run/utmp ]; then u=/run/utmp; else u=/var/run/utmp; fi
  if [ -r "$u" ]; then begin "$CODE" live:utmp; through coded newest 1536000 "$u"; finish read ''; fi          # 4,000 records
  begin text live:sessions
  if [ -d /run/systemd/sessions ]; then sessions | lines; finish read ''; else finish absent ''; fi
  begin text live:containers
  containers | lines; finish read ''

  begin text live:memory
  if [ "$MEMORY" = none ]; then finish skipped 'it was not asked for'
  elif [ -z "$WAIT" ]; then finish absent 'this host has no program called timeout that works here, without which a prepared program could hold the collection up'
  elif ! { command -v dd && command -v od && command -v grep; } > /dev/null; then finish absent 'this host lacks dd, od or grep'
  else memory; finish read ''; fi

  # ---- the logs ----
  begin text file:/etc/timezone
  if [ -r /etc/timezone ]; then clean < /etc/timezone | lines; finish read ''
  elif [ ! -e /etc/localtime ] && [ ! -L /etc/localtime ]; then echo '|UTC'; finish read 'no zone is set on this host, which means UTC'
  elif [ ! -L /etc/localtime ]; then same_zone | lines; finish read 'the zone whose rules are the same as in /etc/localtime'
  else readlink /etc/localtime | sed -n 's,.*zoneinfo//*,,p' | clean | lines; finish read 'from the link /etc/localtime'; fi
  one_file /etc/hostname
  names /var/log -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' \) -mtime "-$((DAYS + 1))" | each_file
  if [ -z "$FIND" ]; then left=$(within /var/log flat | while IFS= read -r f; do case "${f##*/}" in auth.log*|secure*|wtmp*|btmp*|messages*) if older "$f"; then echo; fi ;; esac; done | wc -l)
  else left=$(find /var/log /var/log/audit -maxdepth 1 \( -name 'auth.log*' -o -name 'secure*' -o -name 'wtmp*' -o -name 'btmp*' -o -name 'messages*' -o -name 'audit.log*' \) ! -mtime "-$((DAYS + 1))" | wc -l); fi
  # where logins go to the messages log only (SUSE), its lines about them. Then the audit log's
  if [ ! -e /var/log/auth.log ] && [ ! -e /var/log/secure ]; then names /var/log -maxdepth 1 -name 'messages*' -mtime "-$((DAYS + 1))" | picked auth; fi
  if [ -L /var/log/audit ]; then linked /var/log/audit; elif [ -d /var/log/audit ]; then
    if [ -r /var/log/audit ]; then names /var/log/audit -maxdepth 1 -name 'audit.log*' -mtime "-$((DAYS + 1))" | picked audit; else begin text picked:/var/log/audit; finish denied 'it may not be read'; fi
  fi
  begin text live:journal
  if command -v journalctl > /dev/null; then
    size=$(journal | wc -c)
    through lines newest_journal
    if [ "${size:-0}" -gt "$MOST" ]; then finish partial "the newest $MOST of $size bytes"; elif journalctl --no-pager -q -n 1 > /dev/null; then finish read ''; else finish partial 'journalctl failed'; fi
  else finish absent 'there is no systemd journal here'; fi

  # ---- what starts by itself, accounts, keys, histories ----
  names /etc/crontab /etc/anacrontab /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron /var/spool/at /etc/init.d /etc/rc.d/init.d /etc/rc.local /etc/rc.d/rc.local \
    /etc/profile /etc/profile.d /etc/bash.bashrc /etc/bashrc /etc/zshrc /etc/zsh/zshrc /etc/ld.so.preload /etc/passwd /etc/group ! -type d ! -name '.placeholder' | each_file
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

  begin text live:installed
  if [ -r /var/lib/dpkg/status ] || [ -r /lib/apk/db/installed ] || { command -v rpm > /dev/null && [ -n "$WAIT" ] && { [ -f /usr/lib/sysimage/rpm/Packages.db ] || [ -f /var/lib/rpm/Packages.db ]; }; }; then
    through lines installed
    if [ -n "$bad" ]; then finish partial 'the list did not come to its end'; else finish read ''; fi
  else finish absent 'this system has no list of packages that can be read without writing'; fi

  # ---- only when it was asked for ----
  begin text live:packages
  if [ "$PACKAGES" = none ]; then finish skipped 'it was not asked for'
  elif [ -d /var/lib/dpkg/info ]; then if command -v dpkg > /dev/null && [ -n "$WAIT" ]; then packages; finish read dpkg; else finish absent 'this host lacks dpkg or timeout'; fi
  elif ! command -v rpm > /dev/null || [ -z "$WAIT" ]; then finish absent 'there is no dpkg and no rpm here'
  elif [ -f /usr/lib/sysimage/rpm/Packages.db ] || [ -f /var/lib/rpm/Packages.db ]; then packages; finish read rpm
  else finish absent 'the rpm of this system writes into its own folder when it is asked, and AFA writes nothing on a host'; fi

  # ---- the homes come last: an ordinary account can fill its own ----
  files_at_home | each_file home

  begin text live:end
  echo "|older_logs $left"
  finish read ''
}

printf 'AFA-LINUX 1 %s\n' "$VERSION"
exec 2>/dev/null          # processes end while they are read; what could not be read is in the states
main 4>&1 | awk '{ print } /^S / { n++ } /^S text live:end$/ { whole = 1 } END { if (whole) print "Z " n }'
