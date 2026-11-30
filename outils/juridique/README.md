# Repository checks

This standard-library Python tool checks tracked or staged files for licensing, attribution and credential risks.
Its rules apply uniformly to repository inputs.

## Run

```sh
python3 outils/juridique/verifier_proprete.py
python3 outils/juridique/verifier_proprete.py --arbre
python3 -m pytest -q outils/juridique
```

Exit code `0` means no violation, `1` reports one violation per affected file, and `2` denotes a usage error. The
`--depot <directory>` option selects another checkout.

## Rules

The checker rejects:

- the conventional machine-local `.private/` root;
- opaque archives and generated binary formats unless explicitly authorized;
- common key and certificate containers;
- private-key material and recognizable decompiler output.

Rules are data in `regles.py`. `autorisations.txt` may contain reviewed one-off entries in the form
`path | justification`.

An optional `--copie <path>` review compares text with a machine-local `.private/reference/` directory. This is a
generic reviewer aid; tracked files do not describe the directory's contents or provenance. The comparison normalizes
words and reports shared runs of 12 words without printing source text.

The checker complements code review. It cannot establish authorship, publication rights, or the legal status of a
particular artifact.
