# Third-party data

Skynet's own code is under the MIT License (see `LICENSE`). The datasets below were collected by other people and are redistributed under `victim/logs/external/`. Each keeps its original license. We converted every set into our `Session` fixture format (command times only, no keystrokes) with `victim/external_data.py`; the raw downloads are not committed. Per-set details and our conversion commands are in each directory's `SOURCE.md`.

## Cowrie SSH honeypot logs (held-out bots)

- **Authors:** Mikuláš, Krajčík, Helebrandt, Kotuliak (Slovak University of Technology in Bratislava), 2026.
- **Source:** Zenodo record 21260400 (descriptor doi 10.1038/s41597-026-08668-0).
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/ .
- **Modified:** yes. We streamed one daily member, kept the `cowrie.command.input` events, and sampled 300 sessions into our fixture format (labelled `script`). See `victim/logs/external/cowrie_zenodo21260400/SOURCE.md`.
- The material is provided by its authors "as is", without warranties; see the license.

## Durand et al. honeypot-based CTF dataset (held-out humans)

- **Author:** Mathis Durand et al.
- **Source:** https://github.com/mathis-durand/honeypot-based-ctf-dataset .
- **License:** Creative Commons CC0 1.0 Universal (public domain dedication), https://creativecommons.org/publicdomain/zero/1.0/ . CC0 asks for no attribution; we credit the author anyway.
- **Modified:** yes. Human CTF attacker commands converted into 839 sessions (labelled `human`, exec-style). See `victim/logs/external/durand_ctf/SOURCE.md`.

## Švábenský et al., shell commands of cybersecurity training (held-out humans)

- **Authors:** Švábenský et al., *Data in Brief* 2021 (doi 10.1016/j.dib.2021.107398).
- **Source:** Zenodo record 6670113.
- **License:** Creative Commons Attribution 4.0 International (CC BY 4.0), https://creativecommons.org/licenses/by/4.0/ .
- **Modified:** yes. KYPO training `bash-command` records converted into 352 sessions (labelled `human`), split at idle gaps over 30 minutes. See `victim/logs/external/svabensky/SOURCE.md`.
- The material is provided by its authors "as is", without warranties; see the license.
