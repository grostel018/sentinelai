#!/bin/bash
# Deploys exactly the tested code + model to the victim and proves it (run on the desktop, Git Bash):
#     bash deploy/deploy-victim.sh            (env VICTIM, default kali@192.168.56.10)
#
# 1. ships `git ls-files -- victim deploy attacker requirements.txt` (attacker/ because the suite tests it;
#    includes victim/model/operator.json) plus docs/operator-results.json and docs/figures (the Model page) by tar over ssh into ~/sentinelai.new
# 2. compares SHA-256 manifests computed on both sides (deploy/manifest.py); any difference aborts
# 3. runs the victim test suite there; a failure aborts and leaves ~/sentinelai untouched
# 4. stops sentinel, carries victim-only files (victim/.env, victim/triage_cache.json*) over,
#    swaps ~/sentinelai.new -> ~/sentinelai, removes ~/sentinel-scratch
# 5. reinstalls the capture wrapper / sshd drop-in if they differ from the deployed copies
# 6. writes ~/sentinelai/DEPLOYED.txt (commit, dirty, model hash, file count, time)
set -euo pipefail
cd "$(dirname "$0")/.."

VICTIM="${VICTIM:-kali@192.168.56.10}"
SSH=(ssh -o BatchMode=yes -o ConnectTimeout=5 -o ServerAliveInterval=5 -o ServerAliveCountMax=2 "$VICTIM")
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT

git ls-files -- victim deploy attacker requirements.txt docs/operator-results.json docs/figures > "$TMP/files"
COMMIT="$(git rev-parse HEAD)"
DIRTY=no; [ -n "$(git status --porcelain)" ] && DIRTY=yes
NFILES="$(wc -l < "$TMP/files" | tr -d ' ')"
echo "deploying $COMMIT (dirty=$DIRTY, $NFILES files) to $VICTIM:~/sentinelai"

if ! python deploy/manifest.py crlf . < "$TMP/files" > "$TMP/crlf"; then
  echo "CR line endings in shell scripts (fix before deploying):"; cat "$TMP/crlf"; exit 1
fi
python deploy/manifest.py hash . < "$TMP/files" > "$TMP/local.json"

tar -cf - -T "$TMP/files" | "${SSH[@]}" 'rm -rf ~/sentinelai.new && mkdir ~/sentinelai.new && tar -xf - -C ~/sentinelai.new'
"${SSH[@]}" 'cd ~/sentinelai.new && python3 deploy/manifest.py hash .' < "$TMP/files" > "$TMP/remote.json"
if ! python deploy/manifest.py compare "$TMP/local.json" "$TMP/remote.json"; then
  echo "checksums differ; ~/sentinelai unchanged"; exit 1
fi

echo "running the victim test suite in ~/sentinelai.new ..."
if ! "${SSH[@]}" 'bash -s' <<'EOF'
cd ~/sentinelai.new/victim
python3 -m unittest discover -s tests > /tmp/deploy-tests.log 2>&1
rc=$?
grep -E '^(FAIL|ERROR):' /tmp/deploy-tests.log
grep -E "^(Ran|OK|FAILED)" /tmp/deploy-tests.log
exit $rc
EOF
then
  echo "victim tests failed; ~/sentinelai unchanged (full log: $VICTIM:/tmp/deploy-tests.log)"; exit 1
fi

"${SSH[@]}" 'bash -s' <<'EOF'
set -e
bash ~/sentinelai.new/deploy/sentinelctl.sh stop
# Victim-only files that git never ships (LLM key, LLM triage cache) move to the new copy.
for keep in victim/.env victim/triage_cache.json victim/triage_cache.json.*; do
  for f in ~/sentinelai/$keep; do
    if [ -e "$f" ]; then cp -p "$f" ~/sentinelai.new/victim/; echo "kept ${f#$HOME/sentinelai/}"; fi
  done
done
rm -rf ~/sentinelai.old
if [ -e ~/sentinelai ]; then mv -T ~/sentinelai ~/sentinelai.old; fi
mv -T ~/sentinelai.new ~/sentinelai
rm -rf ~/sentinelai.old ~/sentinel-scratch
cd ~/sentinelai
if cmp -s victim/session_capture/record-shell /usr/local/bin/skynet-record-shell \
   && cmp -s victim/session_capture/sshd-skynet.conf /etc/ssh/sshd_config.d/50-skynet.conf; then
  echo "capture wrapper unchanged"
else
  sudo -n bash deploy/install-capture.sh install
  echo "capture wrapper reinstalled"
fi
if cmp -s victim/sentinel_nft.py /usr/local/sbin/sentinel-nft; then
  echo "firewall helper unchanged"
else
  sudo -n bash deploy/install-enforcer.sh
  echo "firewall helper reinstalled"
fi
EOF

MODEL_SHA="$(python -c 'import json,sys; print(json.load(open(sys.argv[1])).get("victim/model/operator.json", "none"))' "$TMP/local.json")"
printf 'commit=%s\ndirty=%s\nmodel_sha256=%s\nfiles=%s\ndeployed_at=%s\n' \
  "$COMMIT" "$DIRTY" "$MODEL_SHA" "$NFILES" "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
  | "${SSH[@]}" 'cat > ~/sentinelai/DEPLOYED.txt'
echo "deployed $COMMIT (dirty=$DIRTY) to $VICTIM:~/sentinelai; restart: ssh $VICTIM bash sentinelai/deploy/sentinelctl.sh start"
