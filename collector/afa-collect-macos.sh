#!/bin/sh
# AFA's own collector for a Mac. One shell script that needs nothing installed.
#
#   sudo sh afa-collect-macos.sh > mac-01.afa          the last 30 days of the log
#   sudo sh afa-collect-macos.sh 7 > mac-01.afa        the last 7
#   sudo sh afa-collect-macos.sh 30 268435456 downloads,permissions > mac-01.afa       also the two lists named below
#
# The second number is the most bytes of one log. Two lists are taken only when their word is there, because they hold what a person
# did: "downloads" is macOS's list of what was downloaded, and "permissions" which programs may read files, watch or steer this Mac.
#
# It only reads. Everything goes to standard output as one stream, so nothing is written on the Mac, unless you send the
# output to a file there. It installs nothing, starts no service, changes no setting, contacts no machine and attaches to no
# process. The only programs it ends are those that it started itself, when one of them takes too long.
#
# Apple keeps some folders from everybody, root included, until "full disk access" is given to the program that asks. What
# was refused is written down and never worked around. This script gives itself no right.
#
# Never read: the files of the accounts (they hold password hashes), the keychains, private keys, the values of environment
# variables of running programs, the memory of any program (Apple protects it), browsers, mail and messages. Of a configuration
# profile only its name, origin and kinds of settings leave the Mac, because its settings can hold passwords.
#
# The stream is the one of afa-collect-linux.sh: "AFA-MACOS 1 <version>", sections "S <encoding> <name>", each line behind
# a "|", "E <state> <detail>", and "Z <number of sections>" at the end.
#
# Every program here is Apple's own. Their manual pages: ps(1), lsof(8), kmutil(8), who(1), last(1), log(1), dscl(1),
# codesign(1), csrutil(8), spctl(8), sw_vers(1), profiles(1), xattr(1), pkgutil(1). sfltool and systemextensionsctl say what they do when they are called.

VERSION=1.1.0
DAYS=${1:-30}
MOST=${2:-268435456}
ALSO=${3:-none}
case "$DAYS$MOST" in *[!0-9]*) echo "usage: sudo sh afa-collect-macos.sh [days] > mac.afa" >&2; exit 2 ;; esac
case "$ALSO" in 'none'|'downloads'|'permissions'|'downloads,permissions') ;; *) echo "the last word can only be downloads, permissions or downloads,permissions" >&2; exit 2 ;; esac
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
coded() { base64 | fold -w 76 | lines; }          # Apple's base64 writes one line, however long

# macOS has no program called timeout. perl, which comes with it, sets a clock that ends the very program it then becomes
if perl -e 1; then PERL=1; waits() { perl -e 'alarm shift; exec { $ARGV[0] } @ARGV or exit 127' "$@"; }; else PERL=; waits() { shift; "$@"; }; fi
# runs a reader through lines. $bad is not empty when the reader failed
through() {
  bad=$( { { "$@" || echo 1 >&3; } | lines >&4; } 3>&1 )
}
# one question to Apple's programs: the name of the section, and what asks
ask() {
  begin text "live:$1"; shift
  through "$@"
  if [ -n "$bad" ]; then finish partial 'the program that was asked did not finish, or is not on this macOS'; else finish read ''; fi
}

# opens a file once and looks at what it then holds, so that nobody can swap it in between: no link anywhere on the way
# (0x20000000 is O_NOFOLLOW_ANY of macOS 11, which goes with no O_NOFOLLOW beside it), no pipe, and for a file in a home no second name of another file. It gives the newest
# part up to a limit, and says on its third output how that went
READ='use Fcntl; my ($most, $path, $home) = @ARGV; open(my $say, ">&=", 3); $| = 1;
my $any = $^O eq "darwin" && (split /\./, qx(uname -r))[0] >= 20;
sysopen(my $f, $path, O_RDONLY | O_NONBLOCK | ($any ? 0x20000000 : O_NOFOLLOW)) or do { print $say "refused"; exit };
my @s = stat $f; if (!-f _) { print $say "odd"; exit } if ($home && $s[3] != 1) { print $say "second"; exit }
my ($left, $all) = ($s[7], $s[7]); if ($left > $most) { sysseek($f, $left - $most, 0); $left = $most }
my $took = 0; while ($took < $left) { my $n = sysread($f, my $b, $left - $took < 65536 ? $left - $took : 65536); last unless $n; $took += $n; syswrite(STDOUT, $b) }
print $say "$took $all"'
take() { if [ -n "$PERL" ]; then waits 300 perl -e "$READ" "$1" "$2" "$3"; else echo noperl >&3; fi; }

# one file, whole, or its newest part when it is too large. A link is named and not followed.
# The second argument is "home" for what an ordinary account can put there: less of each file, and not more than 64 MB of one home
one_file() {
  case "$1" in
    '//odd '*) begin text live:odd; echo "|${1#//odd }"; finish read ''; return ;;
    '//more '*) begin text live:more; printf '%s\n' "${1#//more }" | clean | lines; finish read ''; return ;;
    '//home') SPENT=0; return ;;
    /dev/*|/private/var/db/dslocal/*|*/Keychains/*|*/../*|[!/]*|*"$NL"*) return ;;
  esac
  if [ -L "$1" ]; then begin text "file:$1"; readlink "$1" | clean | lines; finish link 'a link, not followed'; return; fi
  [ -f "$1" ] || return
  most=$MOST; own=
  if [ "$2" = home ]; then
    own=1; limit=1048576
    case "${1##*/}" in *history*|'com.apple.LaunchServices.QuarantineEventsV2'*|'TCC.db'*) limit=33554432 ;; esac
    if [ "$most" -gt "$limit" ]; then most=$limit; fi
    if [ "$most" -gt $((67108864 - SPENT)) ]; then most=$((67108864 - SPENT)); fi
    if [ "$most" -le 0 ]; then begin text "file:$1"; finish denied 'this home already gave 64 MB, which is the most that is taken of one'; return; fi
  fi
  begin base64 "file:$1"
  told=$( { { take "$most" "$1" "$own" || echo ' late' >&3; } | coded >&4; } 3>&1 )
  case "$told" in
    *late*|'') finish partial 'it could not be read to its end' ;;
    refused) finish denied 'macOS did not let it be read, or a link is on the way to it' ;;
    odd) finish denied 'it is no ordinary file' ;;
    second) finish denied 'it is a second name of another file, so it was not read' ;;
    noperl) finish denied 'this macOS has no perl, which the script reads files with' ;;
    *) SPENT=$((SPENT + ${told% *}))
      if [ "${told% *}" = "${told#* }" ]; then finish read "${told#* } bytes"; elif [ "${told% *}" = "$most" ]; then finish partial "the newest $most of ${told#* } bytes"; else finish partial 'it could not be read to its end'; fi ;;
  esac
}
SPENT=0
each_file() { while IFS= read -r f; do one_file "$f" "$1"; done; }

# the first so many lines. How many more there are is said, with where they lie
first() { awk -v "most=$1" -v "where=$2" '/^\/\/odd / || ++n <= most { print } END { if (n > most) print "//more " n - most " " where }'; }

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
  echo "most $MOST"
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

# the mark that a browser or a mail program puts on what it downloaded, and the addresses it came from. The value is not judged here
marks() {
  has=$(waits 10 xattr "$1" < /dev/null | head -n 50)
  case "$has" in *com.apple.quarantine*) printf 'mark=%s\n' "$(waits 10 xattr -p com.apple.quarantine "$1" < /dev/null | head -c 300 | clean)" ;; esac
  case "$has" in *com.apple.metadata:kMDItemWhereFroms*) printf 'from=%s\n' "$(waits 10 xattr -px com.apple.metadata:kMDItemWhereFroms "$1" < /dev/null | head -c 24000 | tr -cd '0-9A-Fa-f')" ;; esac
}

# configuration profiles: who gave them, when, and which kinds of settings are in them. Never a setting itself: it can be a password.
# Angle brackets inside a value are written as &lt; there, so no value can look like a part of the form
PICK='my ($d, $key, $skip, $items) = (0, "", 0, 0); read(STDIN, $_, 67108864);
sub out { my ($k, $v) = @_; for ($v) { s/&lt;/</g; s/&gt;/>/g; s/&quot;/"/g; s/&apos;/\x27/g; s/&amp;/&/g; tr/\0-\037\177/ / } print $k, " ", substr($v, 0, 300), "\n" }
if (!/<plist/) { out("said", $_); exit }
while (m{<(/?)(dict|array|key|string|true|false|date|integer|real|data)\b[^>]*?(/?)>([^<]*)}g) {
  my ($close, $t, $self, $text) = ($1, $2, $3, $4);
  if ($t eq "dict" || $t eq "array") {
    if ($close) { $d--; $skip = 0 if $d < $skip; $items = 0 if $d < 4 }
    elsif (!$self) { $d++; if ($skip) { } elsif ($key eq "PayloadContent") { $skip = $d } else { $items = 1 if $d == 4 && $key eq "ProfileItems"; print "profile\n" if $d == 3; print "payload\n" if $d == 5 && $items } }
    $key = ""; next
  }
  next if $skip || $close;
  if ($t eq "key") { $key = $text; out("level", $text) if $d == 1; next }
  $text = $t if $t eq "true" || $t eq "false";
  out($key, $text) if $d == 3 && $key =~ /^Profile(DisplayName|Identifier|InstallDate|Organization|RemovalDisallowed|Type|UUID|VerificationState)$/ || $d == 5 && $items && $key =~ /^Payload(DisplayName|Identifier|Type)$/;
  $key = ""
} print "done\n" if m{</plist>}'
profiles_of() { waits 60 profiles show -type configuration -all -output stdout-xml | perl -e "$PICK"; }

# who signed a program, by the signature that lies in it, and whether that holds: anybody can write any name into a certificate
# of his own, so Apple's own seal is asked for by "anchor apple", and a developer's by a chain that ends at Apple. Nobody is
# asked over the network, and the program is not started
signed() {
  since=$(date +%s)
  while IFS= read -r f; do
    case "$f" in '//more '*) printf '%s\n' "$f"; continue ;; esac
    if [ $(($(date +%s) - since)) -gt 600 ]; then echo '//late'; return; fi
    printf 'program %s\n' "$f"
    waits 5 stat -f %z "$f" > /dev/null < /dev/null; how=$?
    if [ "$how" = 1 ]; then case "$f" in *\\*) ;; *) echo gone ;; esac; continue; elif [ "$how" != 0 ]; then continue; fi
    waits 10 codesign -d --verbose=2 "$f" 2>&1 < /dev/null | sed -n -e 's/^\(Identifier=\)/\1/p' -e 's/^\(TeamIdentifier=\)/\1/p' -e 's/^\(Authority=\)/\1/p' -e 's/^\(Signature=\)/\1/p' -e 's/.*\(code object is not signed\).*/\1/p' | cut -c 1-300
    if waits 20 codesign --verify --ignore-resources -R='anchor apple' "$f" < /dev/null; then echo 'holds apple'
    else
      waits 20 codesign --verify --ignore-resources -R='anchor apple generic' "$f" < /dev/null; how=$?
      case "$how" in 0) echo 'holds developer' ;; 1|3) echo 'holds no' ;; esac
    fi
    marks "$f"
    case "$f" in *.app/*) marks "${f%%.app/*}.app" ;; esac           # after its first start only the app's own folder keeps the present mark
  done
}
# what a launchd file starts. The file is opened as every other: no link, no pipe, not too large
word_of() { { take 1048576 "$2" "$3" 3> /dev/null; } | waits 10 plutil -extract "$1" xml1 -o - - | sed -n -e 's/&lt;/</g' -e 's/&gt;/>/g' -e 's/&amp;/\&/g' -e 's,^<string>\(.*\)</string>$,\1,p' | head -n 1; }
starts_of() { while IFS= read -r p; do case "$p" in /*) v=$(word_of Program "$p" "$1"); printf '%s\n' "${v:-$(word_of ProgramArguments.0 "$p" "$1")}" ;; '//more '*) printf '%s\n' "$p" ;; esac; done; }
# lsof writes a letter beyond ASCII as \xc3\xa9. Control characters stay as it wrote them
letters() { if [ -n "$PERL" ]; then perl -pe 's/\\x([89a-f][0-9a-f])/chr hex $1/ge'; else cat; fi; }
# the program of each process first, then those that start by themselves. Not the ones on Apple's sealed volume (some folders
# there lead to the other one, /usr/share/firmlinks lists them), and each once
to_sign() {
  { waits 60 lsof -nPw -d txt -F pn | awk '/^p/ { first = 1; next } /^n/ && first { print substr($0, 2); first = 0 }' | letters
    entries | starts_of ''
    files_at_home | grep -E '/Library/LaunchAgents/[^/]*$|^//more .*LaunchAgents$' | starts_of home; } | awk '
      /^\/\/more / { print; next } !/^\// || seen[$0]++ { next }
      { l = tolower($0) }
      l ~ /^\/(system|usr\/(bin|sbin|libexec|lib)|bin|sbin)\// && l !~ /\/\.\.?\/|\/\/|\\/ && l !~ /^\/(system\/(volumes|library\/(caches|speech|assets|assetsv2|preinstalledassets|preinstalledassetsv2|coreservices\/coretypes\.bundle\/contents\/library))|usr\/libexec\/cups)\// { next } { print }' | first 600 'programs whose signature was to be read'
}
entries() { names /Library/LaunchDaemons /Library/LaunchAgents -maxdepth 1 \( -type f -o -type l \) -name '*.plist'; }

# accounts: names, numbers, homes, shells, who is an administrator, and when an account was made. From accountPolicyData only
# the two times are taken. The password hash lies in another place and is never asked for
accounts() {
  # macOS has some hundred accounts for its services, called _something. One of them that can log in is not left out
  open=$(waits 20 dscl . -list /Users UserShell | awk '$2 !~ /\/(false|nologin)$/ { printf " %s ", $1 }')
  waits 20 dscl . -list /Users UniqueID | while read -r u n; do
    case "$u:$n" in _*:0) ;; _*) case "$open" in *" $u "*) ;; *) continue ;; esac ;; :*) continue ;; esac
    printf 'account %s\nuid %s\n' "$u" "$n"
    printf 'home %s\n' "$(waits 20 dscl . -read "/Users/$u" NFSHomeDirectory | sed -n 's/^NFSHomeDirectory: *//p' | head -n 1)"
    printf 'shell %s\n' "$(waits 20 dscl . -read "/Users/$u" UserShell | sed -n 's/^UserShell: *//p' | head -n 1)"
    printf 'hidden %s\n' "$(waits 20 dscl . -read "/Users/$u" IsHidden | sed -n 's/.*IsHidden: *//p' | head -n 1)"
    waits 20 dscl . -read "/Users/$u" accountPolicyData | awk '/<key>(creationTime|passwordLastSetTime)<\/key>/ { k = $0; gsub(/.*<key>|<\/key>.*/, "", k); next } k != "" { v = $0; gsub(/[^0-9.]/, "", v); sub(/\..*/, "", v); print k " " v; k = "" }'
  done
  printf 'admins %s\n' "$(waits 20 dscl . -read /Groups/admin GroupMembership | sed -n 's/^GroupMembership: *//p')"
}

# ---- the unified log: logins over SSH and screen sharing, and sudo ----
# processImagePath and userID are what the system itself knows of the program that wrote a line
logged() {
  waits 900 log show --style ndjson --info --start "@$(($(date +%s) - DAYS * 86400))" --predicate '((processImagePath == "/usr/sbin/sshd" OR processImagePath == "/usr/libexec/sshd-session" OR processImagePath == "/usr/libexec/sshd-auth") AND (eventMessage CONTAINS "Accepted " OR eventMessage CONTAINS "Failed ")) OR (processImagePath == "/usr/bin/sudo" AND eventMessage CONTAINS "COMMAND=") OR (process == "screensharingd" AND eventMessage BEGINSWITH "Authentication: ")'
}
newest_logged() { { logged || echo '//failed'; } | tail -c "$MOST"; }

# ---- the files in one home folder that say something ----
home() {
  echo '//home'
  for n in .ssh .zsh_sessions .bash_sessions Library Library/LaunchAgents; do if [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi; done
  for n in authorized_keys authorized_keys2; do if [ ! -L "$1/.ssh" ] && { [ -e "$1/.ssh/$n" ] || [ -L "$1/.ssh/$n" ]; }; then printf '%s\n' "$1/.ssh/$n"; fi; done
  if [ -d "$1/Library/LaunchAgents" ] && [ ! -L "$1/Library" ] && [ ! -L "$1/Library/LaunchAgents" ]; then names "$1/Library/LaunchAgents" -maxdepth 1 \( -type f -o -type l \) -name '*.plist' | first 300 "$1/Library/LaunchAgents"; fi
  for n in .zshenv .zprofile .zshrc .zlogin .bashrc .bash_profile .bash_login .profile .zsh_history .bash_history .sh_history .history; do
    if [ -e "$1/$n" ] || [ -L "$1/$n" ]; then printf '%s\n' "$1/$n"; fi
  done
  # Terminal keeps the history of each window apart
  for n in .zsh_sessions .bash_sessions; do if [ -d "$1/$n" ] && [ ! -L "$1/$n" ]; then names "$1/$n" -maxdepth 1 -type f \( -name '*.history' -o -name '*.historynew' \) | first 300 "$1/$n"; fi; done
  # only when it was asked for
  if [ ! -L "$1/Library" ]; then for n in $(databases); do case "$n" in 'downloads') a=Library/Preferences/com.apple.LaunchServices.QuarantineEventsV2 ;; *) a='Library/Application Support/com.apple.TCC/TCC.db' ;; esac
    for e in '' -wal; do if [ -e "$1/$a$e" ] || [ -L "$1/$a$e" ]; then printf '%s\n' "$1/$a$e"; fi; done; done; fi
}
databases() { printf '%s\n' "$ALSO" | tr ',' '\n' | grep -v none; }
homes() {
  echo /private/var/root          # first: an account with a full home must not push it out
  { waits 20 dscl . -list /Users NFSHomeDirectory | awk -v "open=$(waits 20 dscl . -list /Users UserShell | awk '/^_/ && $2 !~ /\/(false|nologin)$/ { printf " %s ", $1 }')" '$1 !~ /^_/ || index(open, " " $1 " ") { sub(/^[^ ]+ +/, ""); print }'; for h in /Users/*; do case "$h" in *"$NL"*) echo '//odd 1' ;; *) printf '%s\n' "$h" ;; esac; done; } | sort -u
}
files_at_home() {
  homes | while IFS= read -r h; do
    case "$h" in
      '//odd '*) printf '%s\n' "$h" ;;
      */../*|*/..|/dev|/dev/*|/var/root|/private/var/root/|/var/empty|/|[!/]*) ;;
      *) if [ -L "$h" ]; then printf '%s\n' "$h"; elif [ -d "$h" ]; then home "$h"; fi ;;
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
  if [ -n "$PERL" ]; then ask profiles profiles_of; else begin text live:profiles; finish partial 'this macOS has no perl, which the script reads them with'; fi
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
  through newest_logged
  if [ -n "$bad" ]; then finish partial 'log did not finish'; else finish read ''; fi
  # since when macOS still has its log
  begin text live:kept
  stat -f '%B' /private/var/db/diagnostics/Persist/*.tracev3 | sort -n | head -n 1 | lines
  finish read ''

  # ---- what starts by itself, keys, histories ----
  names /private/etc/crontab /private/var/at/tabs /private/var/at/jobs /private/etc/periodic /private/etc/profile /private/etc/zshenv /private/etc/zprofile /private/etc/zshrc /private/etc/zlogin /private/etc/bashrc ! -type d ! -name .placeholder | each_file
  entries | each_file
  for d in /private/var/at/tabs /private/var/at/jobs /Library/LaunchDaemons /Library/LaunchAgents; do
    if [ -d "$d" ] && ! ls "$d" > /dev/null; then begin text "file:$d"; finish denied 'macOS did not let this folder be read'; fi
  done
  begin text live:hooks
  for k in LoginHook LogoutHook; do for f in /private/var/root/Library/Preferences/com.apple.loginwindow.plist /Library/Preferences/com.apple.loginwindow.plist; do
    v=$(word_of "$k" "$f" ''); if [ -n "$v" ]; then printf '%s %s\n' "$k" "$(printf '%s' "$v" | clean)"; fi
  done; done | lines
  if command -v plutil > /dev/null && [ -n "$PERL" ]; then finish read ''; else finish partial 'this macOS has no plutil or no perl'; fi

  ask receipts waits 60 pkgutil --pkgs
  begin text live:also; databases | lines; finish read ''
  case "$ALSO" in *permissions*) for e in '' -wal; do printf '%s\n' "/Library/Application Support/com.apple.TCC/TCC.db$e"; done | each_file ;; esac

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
main 4>&1 < /dev/null | awk '{ print } /^S / { n++ } /^S text live:end$/ { whole = 1 } END { if (whole) print "Z " n }'
