"""Hook for PostToolUse and PostToolUseFailure of the shells: a check against Unity's output found a mismatch.

The checks of uforge print one line per kind of result, for example "   38  hash of a script class DIFFERS".
This is the moment when a rule tends to be changed until the numbers fit. So remind of the rule in
external-repo/binary-codegraph/CLAUDE.md, "Porting Unity behaviour". It only reminds, it never blocks.
"""
import json
import re
import sys

MISMATCH = re.compile(r"^\s*\d+\s+.*\bDIFFERS?\b", re.M)
REMINDER = (
    "This check found a mismatch with Unity's output. Before you change a rule, take the C of the Unity function that decides this value "
    "and of every function it calls that can affect it (binary-codegraph: tools/editor_decompile.py --out, it takes a second), and read "
    "them whole, not through head or sed ranges. For exact arithmetic add --asm: the C can hide conversions between float and double. "
    "C# of the Editor is in G:/bcgraph/data/managed-source. Do not try hypotheses against the reference values first; a rising number of matches confirms nothing. "
    "Only when the code has no answer may a rule be marked as inferred, and the note has to name the functions you searched. "
    "A plain bug in our own code needs no lookup."
)


def texts(value):
    """All strings in the result of a tool, whatever its shape."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values():
            yield from texts(v)
    elif isinstance(value, list):
        for v in value:
            yield from texts(v)


def main():
    data = json.loads(sys.stdin.buffer.read().decode("utf-8", "replace"))
    if any(MISMATCH.search(t) for t in texts([data.get("tool_response"), data.get("error")])):
        print(json.dumps({"hookSpecificOutput": {"hookEventName": data.get("hook_event_name", "PostToolUse"), "additionalContext": REMINDER}}))


if __name__ == "__main__":
    main()
