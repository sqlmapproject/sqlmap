#!/usr/bin/env bash

# source ./extra/shutils/autocompletion.sh

DIR="$( cd "$( dirname "${BASH_SOURCE[0]}" )" >/dev/null 2>&1 && pwd )"
WORDLIST=`$(command -v python3 || command -v python) "$DIR/../../sqlmap.py" -hh | grep -Eo '\s\--?\w[^ =,]*' | grep -vF '..' | paste -sd "" -`" --header --method --user-agent"

complete -W "$WORDLIST" sqlmap
complete -W "$WORDLIST" ./sqlmap.py
