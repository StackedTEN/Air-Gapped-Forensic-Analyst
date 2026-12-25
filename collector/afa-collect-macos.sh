#!/bin/sh
# AFA's own collector for a Mac. One shell script that needs nothing installed.
#
#   sudo sh afa-collect-macos.sh > mac-01.afa          the last 30 days of the log
#   sudo sh afa-collect-macos.sh 7 > mac-01.afa        the last 7
#
# It only reads. Everything goes to standard output as one stream, so nothing is written on the Mac, unless you send the
# output to a file there. It installs nothing, starts no service, changes no setting, contacts no machine and attaches to no
# process. The only programs it ends are those that it started itself, when one of them takes too long.
#
# Apple keeps some folders from everybody, root included, until "full disk access" is given to the program that asks. What
# was refused is written down and never worked around. This script gives itself no right.
#
# Never read: the files of the accounts (they hold password hashes), the keychains, private keys, the values of environment
# variables of running programs, the memory of any program (Apple protects it), browsers, mail and messages.
#
# The stream is the one of afa-collect-linux.sh: "AFA-MACOS 1 <version>", sections "S <encoding> <name>", each line behind
# a "|", "E <state> <detail>", and "Z <number of sections>" at the end.
#
# Every program here is Apple's own. Their manual pages: ps(1), lsof(8), kmutil(8), who(1), last(1), log(1), dscl(1),
# codesign(1), csrutil(8), spctl(8), sw_vers(1). sfltool and systemextensionsctl say what they do when they are called.

VERSION=1.0.0
DAYS=${1:-30}
MOST=${2:-268435456}
case "$DAYS$MOST" in *[!0-9]*) echo "usage: sudo sh afa-collect-macos.sh [days] > mac.afa" >&2; exit 2 ;; esac
while case "$DAYS" in 0?*) true ;; *) false ;; esac; do DAYS=${DAYS#0}; done      # 08 would be an octal number
if [ -t 1 ]; then echo "Send the output to a file: sudo sh afa-collect-macos.sh > mac.afa" >&2; exit 2; fi
unset DYLD_INSERT_LIBRARIES DYLD_LIBRARY_PATH DYLD_FRAMEWORK_PATH
LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; HOME=/var/empty; export LC_ALL PATH HOME
NL='
'

begin() { printf 'S %s %s\n' "$1" "$2"; }
finish() { printf 'E %s %s\n' "$1" "$2"; }
lines() { awk '{ print "|" $0 }'; }
clean() { tr '\000-\037\177' ' '; }
coded() { base64 | lines; }
newest() { tail -c "$1" < "$2"; }
whole() { cat < "$1"; }

# macOS has no program called timeout. perl, which comes with it, sets a clock that ends the very program it then becomes
if perl -e 1; then waits() { perl -e 'alarm shift; exec { $ARGV[0] } @ARGV or exit 127' "$@"; }; else waits() { shift; "$@"; }; fi
# runs a reader through coded or lines. $bad is not empty when the reader failed
through() {
  how=$1; shift
  bad=$( { { "$@" || echo 1 >&3; } | "$how" >&4; } 3>&1 )
}
# one question to Apple's programs: the name of the section, and what asks
ask() {
  begin text "live:$1"; shift
  through lines "$@"
  if [ -n "$bad" ]; then finish partial 'the program that was asked did not finish, or is not on this macOS'; else finish read ''; fi
}

# one file, whole, or its newest part when it is too large. A link is named and not followed.
# The second argument is "home" for what an ordinary account can put there: less of it, and no second name of another file
one_file() {
  case "$1" in
    '//odd '*) begin text live:odd; echo "|${1#//odd }"; finish read ''; return ;;
    /dev/*|/private/var/db/dslocal/*|*/Keychains/*|*/../*|[!/]*|*"$NL"*) return ;;
  esac
  if [ -L "$1" ]; then begin text "file:$1"; readlink "$1" | clean | lines; finish link 'a link, not followed'; return; fi
  [ -f "$1" ] || return
  most=$MOST
  if [ "$2" = home ]; then
    limit=1048576
    case "$1" in *history*) limit=33554432 ;; esac
    if [ "$most" -gt "$limit" ]; then most=$limit; fi
    if [ "$(stat -f %l "$1")" != 1 ]; then begin text "file:$1"; finish denied 'it is a second name of another file, so it was not read'; return; fi
  fi
  if ! head -c 1 < "$1" > /dev/null; then begin text "file:$1"; finish denied 'macOS did not let it be read'; return; fi
  size=$(stat -f %z "$1")
  begin base64 "file:$1"
  if [ "${size:-0}" -gt "$most" ]; then through coded newest "$most" "$1"; said="the newest $most of $size bytes"
  else through coded whole "$1"; said=; fi
  if [ -n "$bad" ]; then finish partial 'it could not be read to its end'; elif [ -n "$said" ]; then finish partial "$said"; else finish read "$size bytes"; fi
}
each_file() { while IFS= read -r f; do one_file "$f" "$1"; done; }

# find, with every name on one line: a name with a line break in it could pass for two, so it is counted and left out
names() {
  find "$@" ! -path "*$NL*" -print | sort
  find "$@" -path "*$NL*" -exec sh -c 'echo "//odd $#"' sh {} +
}

# ---- the running system ----
about() {
  echo "at $(date -u '+%Y-%m-%dT%H:%M:%SZ')"
  echo "now $(date +%s)"
  echo "uid $(id -u)"
  echo "self $$"
  echo "days $DAYS"
  echo "system $(uname -srm)"
  echo "release $(sw_vers -productName) $(sw_vers -productVersion) ($(sw_vers -buildVersion))"
  echo "boot $(sysctl -n kern.boottime | sed -n 's/^{ sec = \([0-9]*\),.*/\1/p')"
  echo "sip $(csrutil status | head -n 1)"
  echo "gatekeeper $(spctl --status 2>&1 | head -n 1)"
  # full disk access shows in whether this file can be opened. Nothing in it is read
  if [ "$(id -u)" = 0 ]; then if head -c 1 < '/Library/Application Support/com.apple.TCC/TCC.db' > /dev/null; then echo 'fulldisk yes'; else echo 'fulldisk no'; fi; fi
}
programs() { waits 60 ps -axww -o pid= -o ppid= -o uid= -o lstart= -o args=; }
# the kernel's own answer to what a process runs: for every file that it has mapped as a program or library, its path
files_of() { waits 180 lsof -nPw -d txt -F pn; }
sockets() { waits 60 lsof -nPwi -F pcuftPnT; }
# with the year, where this macOS can say it
last_logins() { waits 60 last -y || waits 60 last; }
extensions() { waits 60 kmutil showloaded --list-only; }

# who signed a program, by the signature that lies in it. Nobody is asked over the network, and the program is not started
signed() {
  while IFS= read -r f; do
    printf 'program %s\n' "$f"
    if [ ! -e "$f" ]; then echo gone; continue; fi
    waits 10 codesign -d --verbose=2 "$f" 2>&1 < /dev/null | sed -n -e 's/^\(Identifier=\)/\1/p' -e 's/^\(TeamIdentifier=\)/\1/p' -e 's/^\(Authority=\)/\1/p' -e 's/^\(Signature=\)/\1/p' -e 's/.*\(code object is not signed\).*/\1/p' | cut -c 1-300
  done
}
# the program of each process, and those that start by themselves. Not the ones on Apple's sealed volume, and each once
to_sign() {
  { waits 60 lsof -nPw -d txt -F pn | awk '/^p/ { first = 1; next } /^n/ && first { print substr($0, 2); first = 0 }'
    for p in /Library/LaunchDaemons/*.plist /Library/LaunchAgents/*.plist /Users/*/Library/LaunchAgents/*.plist; do
      if [ -f "$p" ] && [ ! -L "$p" ]; then plutil -extract Program raw -o - "$p" || plutil -extract ProgramArguments.0 raw -o - "$p"; echo; fi < /dev/null
    done; } | grep '^/' | grep -v -E '^/(System|usr/(bin|sbin|libexec|lib)|bin|sbin)/' | sort -u | head -n 400
}

# accounts: names, numbers, homes, shells, who is an administrator, and when an account was made. From accountPolicyData only
# the two times are taken. The password hash lies in another place and is never asked for
accounts() {
  waits 20 dscl . -list /Users UniqueID | while read -r u n; do
    case "$u" in _*|'') continue ;; esac
    printf 'account %s\nuid %s\n' "$u" "$n"
    printf 'home %s\n' "$(waits 20 dscl . -read "/Users/$u" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: *//p' | head -n 1)"
    printf 'shell %s\n' "$(waits 20 dscl . -read "/Users/$u" UserShell | sed -n 's/^UserShell: *//p' | head -n 1)"
    printf 'hidden %s\n' "$(waits 20 dscl . -read "/Users/$u" IsHidden | sed -n 's/.*IsHidden: *//p' | head -n 1)"
    waits 20 dscl . -read "/Users/$u" accountPolicyData | awk '/<key>(creationTime|passwordLastSetTime)<\/key>/ { k = $0; gsub(/.*<key>|<\/key>.*/, "", k); next } k != "" { v = $0; gsub(/[^0-9.]/, "", v); sub(/\..*/, "", v); print k " " v; k = "" }'
  done
  printf 'admins %s\n' "$(waits 20 dscl . -read /Groups/admin GroupMembership | sed -n 's/^GroupMembership: *//p')"
}

# ---- the unified log: logins over SSH and screen sharing, sudo and su ----
# processImagePath is what the system itself knows of the program that wrote a line, so no other program can pass for it
logged() {
  waits 900 log show --style ndjson --info --start "@$(($(date +%s) - DAYS * 86400))" --predicate '((processImagePath == "/usr/sbin/sshd" OR processImagePath == "/usr/libexec/sshd-session" OR processImagePath == "/usr/libexec/sshd-auth") AND (eventMessage CONTAINS "Accepted " OR eventMessage CONTAINS "Failed ")) OR (processImagePath == "/usr/bin/sudo" AND eventMessage CONTAINS "COMMAND=") OR (process == "screensharingd" AND eventMessage BEGINSWITH "Authentication: ")'
}
newest_logged() { { logged || echo '//failed'; } | tail -c "$MOST"; }

# ---- the files in one home folder that say something ----
home() {
  for n in .ssh .zsh_sessions .bash_sessions Library Library/LaunchAgents; do if [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi; done
  for n in .bash_history .zsh_history .sh_history .history .zshenv .zprofile .zshrc .zlogin .bashrc .bash_profile .bash_login .profile; do
    if [ -e "$1/$n" ] || [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi
  done
  for n in authorized_keys authorized_keys2; do if [ ! -L "$1/.ssh" ] && { [ -e "$1/.ssh/$n" ] || [ -L "$1/.ssh/$n" ]; }; then printf '%s\n' "$1/.ssh/$n"; fi; done
  # Terminal keeps the history of each window apart
  for n in .zsh_sessions .bash_sessions; do if [ -d "$1/$n" ] && [ ! -L "$1/$n" ]; then names "$1/$n" -maxdepth 1 -type f \( -name '*.history' -o -name '*.historynew' \) | head -n 300; fi; done
  if [ -d "$1/Library/LaunchAgents" ] && [ ! -L "$1/Library" ] && [ ! -L "$1/Library/LaunchAgents" ]; then names "$1/Library/LaunchAgents" -maxdepth 1 \( -type f -o -type l \) -name '*.plist' | head -n 300; fi
}
homes() {
  echo /private/var/root          # first: an account with a full home must not push it out
  { waits 20 dscl . -list /Users NFSHomeDirectory | awk '$1 !~ /^_/ { sub(/^[^ ]+ +/, ""); print }'; for h in /Users/*; do case "$h" in *"$NL"*) echo '//odd 1' ;; *) printf '%s\n' "$h" ;; esac; done; } | sort -u
}
files_at_home() {
  homes | while IFS= read -r h; do
    case "$h" in
      '//odd '*) printf '%s\n' "$h" ;;
      */../*|*/..|/dev|/dev/*|/var/root|/private/var/root/|/var/empty|/|[!/]*) ;;
      *) if [ -d "$h" ] && [ ! -L "$h" ]; then home "$h"; fi ;;
    esac
  done
}

main() {
  begin text live:host
  about | lines
  if [ "$(id -u)" = 0 ]; then finish read ''; else finish partial 'not started as root: other accounts and most of the logs cannot be read'; fi

  ask programs programs
  ask files files_of
  ask sockets sockets
  ask kexts extensions
  ask sysext waits 30 systemextensionsctl list
  ask who waits 20 who
  ask signatures signatures_of_all
  ask accounts accounts
  ask last last_logins
  ask background waits 60 sfltool dumpbtm
  begin text live:memory; finish absent 'Apple protects the memory of programs, so there is no such check on macOS'

  # ---- the log ----
  begin text file:/etc/timezone
  readlink /etc/localtime | sed -n 's,.*zoneinfo[^/]*//*,,p' | clean | lines; finish read 'from the link /etc/localtime'
  begin text file:/etc/hostname
  { scutil --get LocalHostName || hostname; } | head -n 1 | clean | lines; finish read ''
  begin text live:unified
  through lines newest_logged
  if [ -n "$bad" ]; then finish partial 'the log could not be read to its end'; else finish read ''; fi
  # since when macOS still has its log
  begin text live:kept
  stat -f '%B' /private/var/db/diagnostics/Persist/*.tracev3 | sort -n | head -n 1 | lines
  finish read ''

  # ---- what starts by itself, keys, histories ----
  names /private/etc/crontab /private/var/at/tabs /private/var/at/jobs /private/etc/periodic /private/etc/profile /private/etc/zshenv /private/etc/zprofile /private/etc/zshrc /private/etc/zlogin /private/etc/bashrc ! -type d ! -name .placeholder | each_file
  names /Library/LaunchDaemons /Library/LaunchAgents -maxdepth 1 \( -type f -o -type l \) -name '*.plist' | each_file
  for d in /private/var/at/tabs /private/var/at/jobs /Library/LaunchDaemons /Library/LaunchAgents; do
    if [ -d "$d" ] && ! ls "$d" > /dev/null; then begin text "file:$d"; finish denied 'macOS did not let this folder be read'; fi
  done
  begin text live:hooks
  for k in LoginHook LogoutHook; do for f in /private/var/root/Library/Preferences/com.apple.loginwindow.plist /Library/Preferences/com.apple.loginwindow.plist; do
    if [ -f "$f" ]; then v=$(plutil -extract "$k" raw -o - "$f") && printf '%s %s\n' "$k" "$(printf '%s' "$v" | clean)"; fi
  done; done | lines
  finish read ''

  # ---- programs that run with their owner's rights ----
  begin text live:suid
  owners_rights | lines
  finish read 'the folders /Library, /Users, /Applications, /private/tmp, /private/var, /usr/local and /opt'

  # ---- the homes come last: an ordinary account can fill its own ----
  files_at_home | each_file home

  begin text live:end
  echo '|older_logs 0'
  finish read ''
}
signatures_of_all() { to_sign | signed; }
owners_rights() { { waits 600 find -x /Library /Users /Applications /private/tmp /private/var /usr/local /opt -type f -perm -4000 \( -path "*$NL*" -exec sh -c 'echo "//odd $#"' sh {} + -o ! -path "*$NL*" -print \) || echo '//failed'; } | sort; }

printf 'AFA-MACOS 1 %s\n' "$VERSION"
exec 2>/dev/null          # processes end while they are read; what could not be read is in the states
main 4>&1 | awk '{ print } /^S / { n++ } /^S text live:end$/ { whole = 1 } END { if (whole) print "Z " n }'
