#!/usr/bin/env python3
"""
Access Control level 19 -- solution & explanation
==================================================

The challenge (`run`)
---------------------
    level19():
        # 40 levels with random 8-char names, values 1..40
        # 5 categories with random 3-char UPPERCASE names
        mac_challenge(128, 1, custom_levels=levels,
                      custom_categories=categories, use_flag_seed=False)

It asks **128 questions** about a category-based Bell-LaPadula (BLP) Mandatory
Access Control model and gives you only **1 second** (`signal.alarm(1)`) to
answer them all. Unlike earlier levels, both the level names *and* the category
names are randomly generated every run ("custom and randomized"), so there is
nothing to hardcode. But the challenge still prints the whole model in its
banner before the timer starts, so we just read it, learn the level ordering,
and apply the model's own rules. (See the hint: drive it with pwntools, read in
the access-control module, answer the questions.)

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
Categories reduce to plain name-sets; only subset relations matter, and those
depend only on which names are present, not on the (hidden) bit values.

Timing: the 1s alarm starts only at the question loop (run:131), after the
whole banner is printed. We read the entire banner untimed, then answer with a
single send+recv round-trip per question -- trivially inside 1 second.

Usage
-----
    python3 level19.py [/challenge/run]   # default: /challenge/run, else ./run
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
    intro = io.recvuntil(b"Levels (first is highest aka more sensitive):\n")
    m_count = COUNT_RE.search(intro.decode("latin-1"))
    num_questions = int(m_count.group(1)) if m_count else 128

    header = io.recvuntil(b"?")  # everything up to the first question's '?'
    text = header.decode("latin-1")

    # Level names are the lines (in printed order) before the "N Categories:"
    # header and the first "Q 1" question. Rank = position, 0 = most sensitive.
    rank = {}
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("Q "):
            break
        if not line or line.endswith(":"):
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
