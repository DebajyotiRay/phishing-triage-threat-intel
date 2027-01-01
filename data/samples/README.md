# data/samples

`synthetic/` holds 32 invented emails (`syn-0001.eml` to `syn-0032.eml`). They are
fiction: reserved domains only, documentation IP addresses only, fictional
organisations, and attachments that contain a harmless marker line.

- They are safe to commit and safe to open in a text editor.
- Do not edit them by hand. Regenerate with `python scripts/make_fixtures.py`
  and check with `python scripts/make_fixtures.py --check`.
- File names carry no label. Labels live in `data/labels/labels_v1.json`.
- Real emails never go here. They go in `data/raw/<source>/`, which is
  git-ignored. See `docs/sample_handling.md`.
- Results on these samples are not real-world accuracy. See `docs/label_schema.md`.
