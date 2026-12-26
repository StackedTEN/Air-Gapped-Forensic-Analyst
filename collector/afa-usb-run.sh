#!/bin/sh
# Collects from the Mac or Linux host it is started on, from a USB drive that the console wrote. Collect-this-Mac.command and
# collect-this-linux-server.sh start it. It is the counterpart of Invoke-AfaUsbRun.ps1, with the same rules.
#
#   sh afa-usb-run.sh                         collect
#   sh afa-usb-run.sh check <names> <addresses>       only say whether a computer with these may be touched (for the tests)
#
# settings.txt, one folder up, holds the case number, the days, and what the customer said must never be touched. This computer's
# own names and present addresses are held against that list before anything else happens. When one of them is on it, or when that
# cannot be told, nothing is collected.
#
# It writes into the folder "collections" on the drive and nowhere else. It contacts no other machine, asks no name service and
# changes no setting. sudo asks for the password in this window, and this script does not see it.
#
# Exit: 0 collected, 1 nothing or only a part, 3 this computer must not be touched.

LC_ALL=C; PATH=/usr/sbin:/usr/bin:/sbin:/bin; export LC_ALL PATH
unset DYLD_INSERT_LIBRARIES LD_PRELOAD
KIT=$(cd "$(dirname "$0")/.." && pwd) || exit 1
NL='
'
say() { printf '  %s\n' "$*"; }
plain() { tr '\000-\011\013-\037\177' ' '; }          # everything but the end of a line
low() { tr '[:upper:]' '[:lower:]'; }

# ---- what this computer calls itself, and where it stands. Only its own settings are asked ----
# one name on each line. "?" stands before one that it may have: a search domain does not say that it is a member of it
my_names() {
  { if [ "$SYSTEM" = Darwin ]; then
      for k in HostName LocalHostName; do scutil --get "$k"; done
      # the first is free text, and the second can come from the network
      scutil --get ComputerName | sed 's/^/?/'; hostname | sed 's/^/?/'
      # its account in Active Directory may have another name
      d=$(dsconfigad -show | sed -n 's/^Active Directory Domain *= *//p' | head -n 1)
      c=$(dsconfigad -show | sed -n 's/^Computer Account *= *//p' | head -n 1)
      if [ -n "$c" ]; then printf '%s\n' "${c%?}"; fi          # without the $ at its end
      if [ -n "$d" ]; then for k in "$(scutil --get LocalHostName)" "${c%?}"; do if [ -n "$k" ]; then printf '%s.%s\n' "$k" "$d"; fi; done; fi
    else
      uname -n; cat /etc/hostname
    fi
    s=$(uname -n); s=${s%%.*}
    # what the hosts file calls this very computer
    awk -v "me=$s" 'BEGIN { me = tolower(me) } { sub(/#.*/, ""); for (i = 2; i <= NF; i++) { split(tolower($i), p, "."); if (p[1] == me) { for (j = 2; j <= NF; j++) if ($j !~ /^localhost/) print $j; next } } }' /etc/hosts
    { awk 'tolower($1) == "search" || tolower($1) == "domain" { for (i = 2; i <= NF; i++) print $i }' /etc/resolv.conf
      awk '$1 == "default_realm" { print $3 }' /etc/krb5.conf
      if [ "$SYSTEM" = Darwin ]; then scutil --dns | awk '$1 == "search" && $2 ~ /^domain/ || $1 == "domain" { print $NF }'; fi
    } | sort -u | while IFS= read -r d; do if [ -n "$d" ] && [ -n "$s" ]; then printf '?%s.%s\n' "$s" "$d"; fi; done
  } 2>/dev/null | plain | low | sed 's/[. ]*$//' | awk 'NF && !seen[$0]++'
}
# gives an address without an interface the one whose own network it lies in (/proc/net/route writes the bytes backwards)
by_route() {
  awk 'function byte(h, i) { return 16 * (index("0123456789ABCDEF", substr(h, 9 - 2 * i, 1)) - 1) + index("0123456789ABCDEF", substr(h, 10 - 2 * i, 1)) - 1 }
    FILENAME != "-" { if (FNR > 1 && $3 == "00000000" && $8 != "00000000") { net[++n] = $2; mask[n] = $8; name[n] = $1 } next }
    { i = "?"; split($2, a, "."); for (r = 1; r <= n; r++) { same = 1; for (b = 1; b <= 4; b++) { d = 256 - byte(mask[r], b); if (int(a[b] / d) != int(byte(net[r], b) / d)) same = 0 } if (same) i = name[r] } print "@ " i " " $2 }' /proc/net/route -
}
# "<interface> <address>" on each line, from every place that has them
my_addresses() {
  { if [ "$SYSTEM" = Darwin ]; then ifconfig -a
    else
      ip -o addr show | awk '$3 ~ /^inet6?$/ { print "@ " $2 " " $4 }'
      ifconfig -a
      awk 'NF == 6 { a = $1; gsub(/..../, "&:", a); sub(/:$/, "", a); print "@ " $6 " " a }' /proc/net/if_inet6
      awk '/^Local:/ { on = 1 } /^Main:/ { on = 0 } /\|--/ { a = $2 } on && /\/32 host LOCAL/ { print "? " a }' /proc/net/fib_trie | by_route
    fi
  } 2>/dev/null | awk '
    /^[^ \t]+:? .*(flags|Link encap)/ { i = $1; sub(/:$/, "", i); next }
    $1 ~ /^inet6?$/ { a = $2; if (a ~ /^addr:/) sub(/^addr:/, "", a); if (a == "addr:") a = $3; put(i, a); next }
    $1 == "@" { put($2, $3) }
    function put(n, a) { sub(/[%\/].*/, "", a); sub(/@.*/, "", n); if (a ~ /^[0-9A-Fa-f.:]+$/ && !seen[n " " a]++) print n " " tolower(a) }'
}
# the interfaces that a way out of this network goes through
ways_out() {
  if [ "$SYSTEM" = Darwin ]; then netstat -rn 2>/dev/null | awk '$1 == "default" && $2 !~ /^link/ { print $4 }'
  else
    awk 'NR > 1 && $2 == "00000000" && $3 != "00000000" { print $1 }' /proc/net/route 2>/dev/null
    awk '$1 ~ /^0+$/ && $2 == "00" && $5 !~ /^0+$/ { print $10 }' /proc/net/ipv6_route 2>/dev/null
  fi
}

# every address rule against every address. One line: "yes ...", "unsure", or "no". Nothing else counts as a no.
# input: "rule <text>" and "at <address>" lines
MATCH='
function hex(s,   i, v, n) { if (length(s) < 1 || length(s) > 4) return -1; v = 0; for (i = 1; i <= length(s); i++) { n = index("0123456789abcdef", substr(s, i, 1)); if (!n) return -1; v = v * 16 + n - 1 } return v }
# the address as numbers of 8 bits in B[1..n], and n; 0 when it is none
function four(s, at,   p, i) { if (split(s, p, ".") != 4) return 0; for (i = 1; i <= 4; i++) { if (p[i] !~ /^(0|[1-9][0-9]?[0-9]?)$/ || p[i] + 0 > 255) return 0; B[at + i] = p[i] + 0 } return 4 }
function bytes(s,   p, q, l, r, i, v, n, tail, gap) {
  split("", B)
  if (s !~ /:/) return four(s, 0)
  tail = 0
  if (s ~ /\./) { i = match(s, /[0-9.]+$/); if (!i || !four(substr(s, i), 12)) return 0; s = substr(s, 1, i - 1) "0:0"; tail = 1 }
  gap = index(s, "::"); if (gap && index(substr(s, gap + 1), "::")) return 0
  if (gap) { l = gap > 1 ? split(substr(s, 1, gap - 1), p, ":") : 0; r = gap + 1 < length(s) ? split(substr(s, gap + 2), q, ":") : 0; if (l + r > 7) return 0 }
  else { l = split(s, p, ":"); r = 0; if (l != 8) return 0 }
  for (i = 1; i <= 8; i++) {
    if (tail && i > 6) break
    v = i <= l ? hex(p[i]) : i > 8 - r ? hex(q[i - 8 + r]) : 0
    if (v < 0) return 0
    B[2 * i - 1] = int(v / 256); B[2 * i] = v % 256
  }
  return 16
}
function mapped(   i) { for (i = 1; i <= 10; i++) if (B[i]) return 0; return B[11] == 255 && B[12] == 255 }
function shrink(   i) { for (i = 1; i <= 4; i++) B[i] = B[i + 12] }
$1 == "at" { n = bytes($2); if (n == 16 && mapped()) { shrink(); n = 4 } if (n) { at[++k] = $2; len[k] = n; for (i = 1; i <= n; i++) byte[k, i] = B[i] } next }
$1 == "placed" { placed = 1; next }
$1 == "rule" {
  c = split($2, p, "/"); n = bytes(p[1]); most = 8 * n
  if (!n || c > 2 || c == 2 && (p[2] !~ /^[0-9][0-9]?[0-9]?$/ || p[2] + 0 > most)) { print "odd " $2; done = 1; exit }
  bits = c == 2 ? p[2] + 0 : most
  if (n == 16 && mapped()) { shrink(); n = 4; bits = bits > 96 ? bits - 96 : 0 }
  for (j = 1; j <= k; j++) {
    if (len[j] != n) continue
    same = 1
    for (i = 1; i <= n && same; i++) { left = bits - 8 * (i - 1); if (left <= 0) break; d = 1; for (b = left; b < 8; b++) d *= 2; same = int(byte[j, i] / d) == int(B[i] / d) }
    if (same) { print "yes " at[j] " is in " $2; done = 1; exit }
  }
  if (!placed) { print "unsure " $2; done = 1; exit }
}
END { if (!done) print "no" }'

# does an address say where this computer stands? One that was cut off has none left
telling() { case "$1" in ''|127.*|169.254.*|0.0.0.0|::|::1|fe[89ab]?:*) return 1 ;; esac; return 0; }

# a name that says nothing about a domain: it has none, or one that home networks and installers give to everybody
bare() {
  case "$1" in *.localdomain|*.lan|*.home|*.home.arpa|*.internal) return 0 ;; *.local) case "${1%.local}" in *.*) return 1 ;; esac; return 0 ;; *.*) ;; *) return 0 ;; esac
  case "$1" in *[!a-z0-9_.-]*|.*|*.|*..*) return 0 ;; esac
  return 1
}

# why this computer is on the customer's list, or nothing. $1 the rules, $2 the names, $3 the addresses, $4 "yes" when it stands somewhere
why_not() {
  rules=$1; names=$2; addresses=$3; placed=$4
  domain=
  oldifs=$IFS; IFS=$NL; set -f
  for n in $names; do case "$n" in '?'*) ;; *) if ! bare "$n"; then domain=1; fi ;; esac; done
  for rule in $rules; do
    x=$(printf '%s' "$rule" | low | sed 's/^ *//; s/[. ]*$//')
    if [ -z "$x" ]; then continue; fi
    ip=${x%%/*}
    case "$ip" in *[!0-9a-f.:]*) number= ;; *:*) number=1 ;; *[!0-9.]*) number= ;; *.*.*.*) number=1 ;; *) number= ;; esac
    if [ -n "$number" ]; then
      said=$({ for a in $addresses; do printf 'at %s\n' "$a"; done; if [ "$placed" = yes ]; then echo placed; fi; printf 'rule %s\n' "$x"; } | awk "$MATCH")
      case "$said" in
        no) continue ;;
        yes\ *) printf '%s\n' "${said#yes }" ;;
        unsure\ *) printf '%s\n' "it has no connection that leads anywhere now, so it cannot be told whether $rule means it" ;;
        *) printf '%s\n' "$rule cannot be read, and it may mean this computer" ;;
      esac
      break
    fi
    case "$x" in *[!a-z0-9_.*?-]*) printf '%s\n' "$rule cannot be read, and it may mean this computer"; break ;; esac
    case "$x" in *[*?]*) wild=1 ;; *) wild= ;; esac
    first=${x%%.*}; begins=${x%%[*?.]*}
    hit=
    for m in $names; do
      n=${m#\?}; s=${n%%.*}
      # shellcheck disable=SC2254       # the rule is a pattern, and only of letters, digits and _ . * ? -
      case "$n" in $x) hit=1 ;; esac
      # shellcheck disable=SC2254
      case "$s" in $x) hit=1 ;; esac
      if [ -z "$wild" ]; then
        case "$n" in *".$x") hit=1 ;; esac
        if [ "$first" = "$s" ]; then case "$x" in *.*) if [ -z "$domain" ] && bare "$n"; then hit=1; fi ;; *) hit=1 ;; esac; fi
      elif [ -z "$hit" ] && [ -z "$domain" ]; then
        case "$x" in *.*) case "$s" in "$begins"*) printf '%s\n' "it is in no domain, so it cannot be told whether $rule means it"; hit=2 ;; esac ;; esac
      fi
      if [ -n "$hit" ]; then break; fi
    done
    if [ "$hit" = 1 ]; then printf '%s\n' "$n is meant by $rule"; fi
    if [ -n "$hit" ]; then break; fi
  done
  set +f; IFS=$oldifs
}

# settings.txt: "<name> <value>" lines, one "exclude" for each rule, and "end <number of rules>" as the last one
setting() { tr -d '\r' < "$KIT/settings.txt" | sed -n "s/^$1 //p"; }
stopped() {
  echo
  say "STOP. This computer is, or may be, one that the customer said must not be touched: $1."
  say 'Nothing was collected and nothing was changed. Take the drive out.'
  exit 3
}
failed() { say "NOTHING WAS COLLECTED. $1"; exit 1; }

collect() {
  out=$KIT/collections
  mkdir "$out" 2>/dev/null
  if [ ! -d "$out" ] || [ -L "$out" ] || [ ! -w "$out" ]; then
    if [ "$SYSTEM" = Darwin ]; then failed 'This Mac cannot write to the drive. A drive in the format NTFS can only be read on a Mac: use one in the format exFAT.'; fi
    failed 'This account cannot write to the drive. Mount it so that it can, or start this file with sudo.'
  fi
  if [ ! -r "$KIT/collector/$collector" ]; then failed "$collector is missing on the drive. Write the drive again from the console."; fi
  if [ "$(id -u)" = 0 ]; then set --; elif command -v sudo > /dev/null; then set -- sudo -p "  The password of %u on this computer, for sudo: "; else failed 'This account is not root and there is no sudo here. Log in as root and start this file again.'; fi
  days=$(setting days); memory=$(setting memory); also=$(setting also)
  case "$days" in ''|*[!0-9]*) failed 'settings.txt does not say how many days. Write the drive again from the console.' ;; esac
  set -- "$@" sh -s "$days"
  if [ "$SYSTEM" = Linux ]; then case "$memory" in maps|code) set -- "$@" 268435456 "$memory" ;; esac
  else case "$also" in 'downloads'|'permissions'|'downloads,permissions') set -- "$@" 268435456 "$also" ;; esac; fi
  host=$(printf '%s\n' "$names" | awk '!/^\?/ { sub(/\..*/, ""); print; exit }' | tr -c 'a-z0-9_\n-' '-' | cut -c 1-60)
  name=$host-$(date -u '+%Y%m%dT%H%M%SZ'); part=$out/$name-not-finished.afa; file=$out/$name.afa
  if [ -e "$part" ] || [ -e "$file" ]; then failed "$name.afa is on the drive already."; fi

  say "Collecting from this $called ($host) for case $(setting number). It only reads."
  if [ "$(id -u)" != 0 ]; then say 'Most of it can be read only with administrator rights, so sudo asks for your password now.'; fi
  say 'It takes a few minutes, on a busy computer up to 40. Leave this window open and the drive in place.'
  # says every half minute that it still works, once the collector has begun
  { cd /; trap 'kill "$nap"; exit' TERM; while sleep 30 & nap=$!; wait "$nap"; do size=$(wc -c < "$part") || exit; if [ "$size" -gt 0 ]; then say "still reading, $((size / 1048576)) MB so far"; fi; done; } 2>/dev/null &
  ticker=$!
  trap 'kill "$ticker" 2>/dev/null' EXIT
  trap 'exit 1' HUP INT TERM
  "$@" < "$KIT/collector/$collector" > "$part"
  kill "$ticker" 2>/dev/null; wait "$ticker" 2>/dev/null
  echo
  if [ ! -s "$part" ]; then rm -f "$part"; failed 'The lines above say why. sudo needs an account that administers this computer.'; fi
  end=$(tail -c 100 "$part" | tail -n 1)
  if [ "$end" != "Z $(grep -a -c '^S ' "$part")" ]; then
    say "ONLY A PART WAS COLLECTED. It broke off before its end and is kept as $name-not-finished.afa."
    say 'The drive may be full, or one file has reached the 4 GB that a drive in the format FAT32 allows. Start this file again when that is settled.'
    exit 1
  fi
  if [ "$SYSTEM" = Darwin ]; then sum=$(shasum -a 256 "$part"); else sum=$(sha256sum "$part"); fi
  sum=$(printf '%s' "$sum" | sed -n 's/^\\*\([0-9a-f]\{64\}\) .*/\1/p')
  if [ -n "$sum" ]; then printf '%s  %s\n' "$sum" "$name.afa" > "$file.sha256"; else say 'This computer has no program for a SHA-256, so the file has none until the console takes it.'; fi
  mv "$part" "$file" || failed "The file is whole but could not get its name. It is $name-not-finished.afa."
  sync
  say "Done: $name.afa"
  say 'Eject the drive properly. The next computer can follow with the same drive.'
  exit 0
}

main() {
  if [ "$1" != check ]; then
    SYSTEM=$(uname -s)
    case "$SYSTEM" in
      Darwin) collector=afa-collect-macos.sh; called='Mac' ;;
      Linux) collector=afa-collect-linux.sh; called='Linux server' ;;
      *) failed "This drive has no collector for $SYSTEM. It has one for Windows, for Macs and for Linux servers." ;;
    esac
  fi
  if [ ! -r "$KIT/settings.txt" ]; then failed 'settings.txt is not beside this file. Write the drive again from the console.'; fi
  rules=$(setting exclude)
  count=$(printf '%s' "$rules" | awk 'END { print NR }')
  if [ "$(tr -d '\r' < "$KIT/settings.txt" | tail -n 1)" != "end $count" ]; then failed 'settings.txt is not whole, so it does not say what must never be touched. Write the drive again from the console.'; fi
  placed=
  if [ "$1" = check ]; then
    names=$(printf '%s\n' "$2" | tr ' ' '\n'); addresses=$(printf '%s\n' "$3" | tr ' ' '\n')
    for a in $addresses; do if telling "$a"; then placed=yes; fi; done
  else
    names=$(my_names); rows=$(my_addresses); addresses=$(printf '%s\n' "$rows" | sed 's/^[^ ]* //' | sort -u)
    out=" $(ways_out | tr '\n' ' ') "
    placed=$(printf '%s\n' "$rows" | while read -r i a; do case "$out" in (*" $i "*) if telling "$a"; then echo yes; break; fi ;; esac; done)      # macOS's bash 3.2 needs the opening bracket here
    if [ -z "$names" ]; then stopped 'it does not say its own name, so that cannot be told'; fi
  fi
  why=$(why_not "$rules" "$names" "$addresses" "$placed")
  if [ -n "$why" ]; then stopped "$why"; fi
  if [ "$1" = check ]; then echo free; exit 0; fi
  collect
}

main "$@"
