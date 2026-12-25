<!--
Keep this file short: only the overview of the subprojects below. Conventions do not go here.

Their text lives in the binary-codegraph subrepo (external-repo/binary-codegraph/CLAUDE.md)
so that it travels with that repository when the work is migrated to another machine.

Why the indirection: Claude Code loads CLAUDE.md files in SUBDIRECTORIES of the working
directory lazily (only once Claude reads a file in that subtree), and does NOT re-inject them
after /compact. An @-import inside the launch-root CLAUDE.md is expanded into context at
session start and is re-injected with this file after compaction, so the convention stays
loaded through long sessions.

Session cwd is G:/codingnet/ghidra. binary-codegraph is a SEPARATE git repository, excluded
from this one via .git/info/exclude; nothing here is read by its gates.

This file itself does not travel — recreate it (overview and import line) on a new machine.
-->

# Subprojects

Both are separate git repositories under `external-repo/`, excluded from this one. Run git inside the one you change.

- **`external-repo/uforge`**: standalone build tool for Unity projects, Unity `2022.3.62f3 (96770f904ca7)`. It builds
  AssetBundles and Players (Android first) from project sources without starting the Unity Editor: a C# host in `managed/`
  drives a C++17 core in `native/`. Start with `README.md`; designs are in `docs/design/`, verified Unity behaviour and
  pitfalls in `docs/lessons/`, verification scripts in `tools/`. It has no CLAUDE.md of its own.
- **`external-repo/binary-codegraph`**: static analysis databases built from binaries with Ghidra, including the
  2022.3.62f3 Editor: the C of all functions of `Unity.exe` and the C# of the Editor's assemblies are there, ready to
  search. uforge ports Unity's behaviour, so look things up there first; the rule and the commands are in the file
  imported here:

@external-repo/binary-codegraph/CLAUDE.md
