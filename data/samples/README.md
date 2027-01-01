# data/samples

Two folders of invented emails, 32 each. They are fiction: reserved domains only,
documentation IP addresses only, fictional organisations, and attachments that
contain a harmless marker line.

| Folder | Version | Status |
|---|---|---|
| `synthetic_v2/` | v2, `syn-1001` to `syn-1032` | Current. Use this one. |
| `synthetic/` | v1, `syn-0001` to `syn-0032` | Deprecated and frozen. Kept as the record of a shortcut that v2 fixes. |

- They are safe to commit and safe to open in a text editor.
- Do not edit them by hand. Regenerate with `python scripts/make_fixtures.py` and
  check with `python scripts/make_fixtures.py --check`.
- File names carry no label. Labels live in `data/labels/`.
- Real emails never go here. They go in `data/raw/<source>/`, which is
  git-ignored. See `docs/sample_handling.md`.
- Results on these samples are not real-world accuracy. See `docs/label_schema.md`.
