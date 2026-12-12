#!/usr/bin/env python3
"""
Access Control level 18 -- solution & explanation
==================================================

The challenge (`run`)
---------------------
    level18() -> mac_challenge(64, 1, use_flag_seed=False)

It asks **64 questions** about a category-based Bell-LaPadula (BLP) Mandatory
Access Control model and gives you only **1 second** (`signal.alarm(1)`) to
answer all of them. A human cannot read+type 64 yes/no answers that fast, and
because `use_flag_seed=False` the questions are freshly random every run, so
there is nothing to precompute. The intended solution (see the challenge hint)
is to drive the process with pwntools: parse each question and reply using the
model's own rules -- which the challenge conveniently prints for us.

This is the same model as level 17; only the number of questions changed
(64 instead of 20). The solver below reads the count from the challenge banner,
so it works unchanged for every MAC level (13-18).

The model (exactly as `run` decides it, lines 163-170)
------------------------------------------------------
Every Subject and Object has a security *level* and a set of *categories*.

    is_allowed_by_level = (subject.level >= object.level) if read
                          (object.level  >= subject.level) if write
    if is_allowed_by_level:
        read :  allowed iff object_categories  is subset of  subject_categories
        write:  allowed iff subject_categories is subset of  object_categories
    else:       not allowed

Intuition (BLP = "no read up, no write down"):
    * READ  needs the subject to *dominate* the object  -> "read down" only.
    * WRITE needs the object  to *dominate* the subject -> "write up" only.
    * A dominates B  <=>  A.level >= B.level  AND  A.categories >= B.categories.

Levels: we never need the hidden integer values. The challenge prints the
levels "(first is highest aka more sensitive)" (run:121), so a level's rank is
simply its position in that printed list -- index 0 is the most sensitive.

Usage
-----
    python3 level18.py [/challenge/run]   # default: /challenge/run, else ./run
"""

import os
import re
import sys

from pwn import process, context

# One regex covers both question formats the challenge emits:
#   with categories    (levels 15-19):  "... and categories {A, B} read ... and categories {C}?"
#   without categories (levels 13/14):  "... level TS read an Object with level S?"
# The category groups are optional so the same solver works for every MAC level.
QUESTION_RE = re.compile(
    r"Subject with level (?P<sl>.+?)(?: and categories \{(?P<sc>[^}]*)\})? "
    r"(?P<action>read|write) an Object with level (?P<ol>.+?)"
    r"(?: and categories \{(?P<oc>[^}]*)\})?\?"
)

# The intro line (run:119) states how many questions will be asked.
COUNT_RE = re.compile(r"answer (\d+) questions")


def parse_categories(group: str) -> set:
    """'{A, B}' body -> {'A', 'B'};  empty '{}' body or None -> set()."""
    if not group:
        return set()
    return {c.strip() for c in group.split(",") if c.strip()}


def is_allowed(rank: dict, q: dict) -> bool:
    """Apply the BLP rules above. `rank[name]` is lower for more-sensitive levels."""
    s_rank, o_rank = rank[q["sl"]], rank[q["ol"]]
    s_cats, o_cats = parse_categories(q["sc"]), parse_categories(q["oc"])

    if q["action"] == "read":
        # "read down": subject must dominate object.
        return s_rank <= o_rank and o_cats.issubset(s_cats)
    else:
        # "write up": object must dominate subject.
        return o_rank <= s_rank and s_cats.issubset(o_cats)


def solve(path: str) -> None:
    context.log_level = "error"
    io = process([path])

    # --- Setup (untimed: the 1s alarm only starts at the question loop, run:131) ---
    # Read the intro banner up to (and including) the level header, then the
    # level list and the first question. Everything here is free of the alarm.
    intro = io.recvuntil(b"Levels (first is highest aka more sensitive):\n")
    num_questions = int(COUNT_RE.search(intro.decode("latin-1")).group(1)) if COUNT_RE.search(intro.decode("latin-1")) else 64

    header = io.recvuntil(b"?")  # everything up to the first question's '?'
    text = header.decode("latin-1")

    # Level names are the lines before the "N Categories:" header (or before "Q 1").
    rank = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.endswith(":") or line.startswith("Q "):
            if line.startswith("Q "):
                break
            continue
        if line not in rank:
            rank[line] = len(rank)

    # The first question text is the tail of `header` after the last "Q N." marker.
    first_q = text[text.rindex("Q "):]

    # --- Answer loop: `num_questions` questions, 1 second. One round-trip each. ---
    question = first_q
    for i in range(num_questions):
        m = QUESTION_RE.search(question)
        answer = b"yes" if is_allowed(rank, m.groupdict()) else b"no"
        io.sendline(answer)
        if i < num_questions - 1:
            # Fetch the next question. recvuntil('?') skips the "Correct!" line and
            # the next "Q N." prefix automatically (no question contains another '?').
            question = io.recvuntil(b"?", drop=False).decode("latin-1")

    # After the final answer, read whatever is left: the flag on success.
    rest = io.recvall(timeout=5).decode("latin-1", errors="replace")
    io.close()

    print(rest, end="")
    for line in rest.splitlines():
        if line.startswith("pwn.college{") or line.startswith("flag{"):
            print("\nFlag:", line.strip())


if __name__ == "__main__":
    default = "/challenge/run" if os.path.exists("/challenge/run") else "./run"
    solve(sys.argv[1] if len(sys.argv) > 1 else default)
