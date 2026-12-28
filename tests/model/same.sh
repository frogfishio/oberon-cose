#!/bin/sh
# same.sh PROGRAM FOLDER: the stored cases are those that the model writes, and OpenSSL 4 says
# of every signature in them what the model says. Runs in the folder of the library.
# It is taken from Homebrew, or from the path elsewhere; OPENSSL names another one. LibreSSL is refused.
program=$1; new=$2/new
tool=${OPENSSL:-/opt/homebrew/opt/openssl@4/bin/openssl}
[ -x "$tool" ] || tool=openssl
have=$("$tool" version 2>/dev/null) || have="no openssl"
case $have in "OpenSSL 4."*) ;; *) echo "not available here: OpenSSL 4; $tool is ${have%% (*}. Nothing was compared." >&2; exit 1 ;; esac
rm -rf "$new" && mkdir -p "$new/cases/src" "$new/seeded/src" "$new/judge" || exit 1
"$program" "$new" || exit 1
for package in cases seeded; do diff -r "tests/$package/src" "$new/$package/src" >"$new/diff" || { echo "tests/$package is not what the model writes"; head -c 2000 "$new/diff"; exit 1; }; done

cd "$new/judge" || exit 1
count=0
while read -r want algorithm n key code; do
  got=wrong
  case $algorithm in
    HMAC) made=$("$tool" dgst -sha256 -mac HMAC -macopt "hexkey:$key" "data.$n") || exit 1; [ "${made##* }" = "$code" ] && got=right ;;
    EdDSA) "$tool" pkeyutl -verify -pubin -keyform DER -inkey "key.$key" -rawin -in "data.$n" -sigfile "signature.$n" >answer 2>&1 && got=right ;;
    *) "$tool" pkeyutl -verify -pubin -keyform DER -inkey "key.$key" -rawin -digest "$algorithm" -in "data.$n" -sigfile "signature.$n" >answer 2>&1 && got=right ;;
  esac
  # A wrong signature must be found wrong. A key or a file that cannot be read is no answer.
  [ $algorithm = HMAC ] || grep -q "^Signature Verif" answer || { cat answer; exit 1; }
  [ $got = "$want" ] || { echo "signature $n: OpenSSL says $got, the model $want"; exit 1; }
  count=$((count + 1))
done <list
echo "$count signatures judged by $("$tool" version)"
[ $count -ge 500 ]
