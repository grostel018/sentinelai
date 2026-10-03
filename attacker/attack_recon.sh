#!/bin/bash
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
gobuster dir -u http://192.168.56.10 -w "$DIR/wordlists/small_paths.txt" -t 4
