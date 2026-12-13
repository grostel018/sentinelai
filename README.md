# Skynet

Skynet is a live "reverse Turing test" for SSH. When someone logs into the lab server, Skynet watches how they behave during the session and decides who is typing: a real human, a plain script, or an AI agent. It blocks automated attackers (and anyone who acts on planted bait) on its own, and it sends anyone who might be a person to review instead of blocking them. A small chat assistant answers questions about any session and says why it was blocked.

The repository is named `sentinelai` on GitHub and the working folder is `automated_flag`; the product itself is Skynet. All three names point at the same project.

![Skynet dashboard, replaying an AI-agent session](docs/figures/dashboard_session.png)

## Quick start (no setup, no VMs)

You only need Python 3.11 or newer. Everything in the quick start uses the standard library.

```
python victim/dashboard.py --demo
```

Then open http://127.0.0.1:8787/ . This serves a committed demo database, so you can click through real recorded sessions, see the belief rise command by command, read the decision and its reasons, and ask the assistant "why was session X blocked?" without installing anything or starting any virtual machine.

## What you can do with it

- **Watch a session being judged.** Open the Sessions tab, pick a recorded session, and step through it. Each command updates Skynet's belief about who is typing, and bait hits and the final decision are shown with the reasons behind them.
- **Ask the assistant.** Open Ask Skynet on the right edge (or press `/`) and ask about a session ("why was session X blocked?") or about the log activity. Every answer cites the session, command, or action it used, and the page shows which backend answered (hosted model, local model, or the built-in template).
- **See the results.** The Model tab shows the model's scores with confidence intervals, the confusion matrix, and the live-policy safety numbers, read straight from the generated results files.
- **Run it for real (lab).** With the two VMs up, Skynet reads the victim's auth log and sessions live and blocks automation at the firewall. See "Full lab" below.
- **Reproduce every number.** Retrain the model and regenerate the results tables and figures with the commands under "Reproduce the results".

## Run the tests

```
cd victim
python -m unittest discover -s tests
```

You should see something like `OK` with about 27 skipped and 1 expected failure. The skipped tests are the ones that need scikit-learn (the model-training tests); they run on the desktop, not on the victim VM. Two log-rotation tests also skip on Windows because they need Linux file semantics.

## Reproduce the results

The victim needs no install. To retrain the model and rebuild the results and figures on a desktop:

```
pip install -r requirements.txt
python victim/operator_train.py
```

This writes the deployed model to `victim/model/operator.json`, the results to `docs/operator-results.md` and `docs/operator-results.json`, and the figures to `docs/figures/`.

The live anomaly scorer uses an optional model file (`victim/model/sentinel_iforest.joblib`) that is not committed. The pipeline runs fine without it (that scorer is off by default). To rebuild it:

```
python victim/ml_train.py
```

## Course submission package

Build a zip of a tagged commit (nothing untracked, no git history, no secrets):

```
bash deploy/make-submission.sh <tag>
```

Submit that zip with the report and the slides. The script refuses to build if a secret or model file ever slipped in.

## Full lab (optional)

Running Skynet live needs the two lab VMs (an Ubuntu victim and a Kali attacker, host-only network). The lab passwords (`letmein` and the bait passwords) are deliberate decoys on a closed host-only network, not real secrets.

```
bash deploy/lab-check.sh       # checks the lab is ready (VMs reachable, clocks, firewall, capture)
bash deploy/deploy-victim.sh   # ships the tested code and model to the victim, compares checksums, runs the victim tests there
bash deploy/demo-shots.sh      # drives the live demo sequence
```

## Requirements

- **To run the demo and the tests:** Python 3.11+ (standard library only). Nothing to install.
- **To retrain and reproduce results:** the pinned packages in `requirements.txt` (scikit-learn, numpy, scipy, matplotlib and their dependencies), installed on a desktop.
- **To run the full lab live:** the two VirtualBox VMs and a host-only network. The victim VM runs Python 3.14 with the standard library only.

## Troubleshooting

- **`ModuleNotFoundError: sklearn`** when training or reproducing results: run `pip install -r requirements.txt` first. The demo and the core tests do not need it.
- **The model-training tests are skipped:** that is expected without scikit-learn installed. Install the requirements to run them.
- **Two tailer tests skip on Windows:** they need Linux rename/rotation semantics. Run them on Linux (or the victim) if you want them.
- **The demo port is busy:** `python victim/dashboard.py --demo --port 8788` (then open that port).
- **Live lab only:** if `deploy/lab-check.sh` reports a clock difference, run `python deploy/lab_clock.py`. If it says the desktop clock is wrong, sync Windows time first. Kali's SSH console can hang on the host-only network; run attacks from the Kali console directly.

## Layout

| Directory | What is in it |
|---|---|
| `victim/` | The system that runs on the protected server: capture, parser, features, model, policy, enforcer, dashboard, assistant, and the tests. Standard library only at runtime. |
| `attacker/` | The lab attack side (Kali): scripts and the AI-agent harnesses used to generate sessions. |
| `deploy/` | Lab scripts: deploy to the victim, lab check, time sync, demo driver, fail2ban jail. |
| `ml_study/` | The NSL-KDD baseline study (a separate, classic IDS dataset), kept as a short comparison. |
| `docs/` | Start at `docs/README.md`: the story, dataset, results, numbers pack, code tour, ADRs, and the lab notebook. Working/process files are under `docs/dev/`. |

## Data sources

The sessions used for training and evaluation are described in `docs/dataset.md`. Three external datasets are redistributed under `victim/logs/external/`; their authors and licenses are listed in `THIRD_PARTY.md`.

## Limits

Skynet is a lab project on a small dataset, and the results are honest about that. The main limits (small sample, few AI frameworks, lab-collected humans, the pasted-command edge case) are written up in `docs/dataset.md` and in `docs/operator-results.md`. Read those before quoting a number.
