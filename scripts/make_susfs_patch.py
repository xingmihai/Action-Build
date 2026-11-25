#!/usr/bin/env python3
"""Generate a tree-adapted SUSFS patch from susfs4ksu's 50_add_susfs_in_gki-android15-6.6.patch.

Why this exists
---------------
The branch used to ship a hand-trimmed patches/susfs_50_los144.patch. That file
never landed in the workspace, and pinning a static copy silently drifts whenever
upstream changes hunk structure. So we build it at CI time instead.

Method
------
1. Split the upstream patch into file segments, and each segment into hunks
   (boundaries: 'diff --git ' / '--- ' for segments, '^@@ ' for hunks).
2. Dry-run the whole patch against the real tree. If it is clean, emit it as-is.
3. Otherwise dry-run each failing segment, then each hunk of that segment on its
   own, and drop only the hunks that still fail. This is what handles the known
   fs/proc/task_mmu.c case: upstream ships two alternative hunks for Case 4 of
   show_smaps_rollup(), one written against 6.6.118 (no `last_vma_end =`) and one
   against 6.6.144. On 6.6.144 the first fails and the second applies with an
   offset, so dropping the first loses no functionality.
4. Re-dry-run the reassembled patch: rc must be 0 and no FAILED may appear.
5. Print counts so the CI log records exactly what was dropped.

No hunk numbers are hard-coded; upstream may reorder freely.

Usage: make_susfs_patch.py <upstream.patch> <kernel_tree> <output.patch>
"""
import os
import subprocess
import sys


def dry_run(text, tree):
    p = subprocess.run(
        ["patch", "-p1", "--dry-run", "--batch", "--forward"],
        input=text, cwd=tree, capture_output=True, text=True,
    )
    out = (p.stdout or "") + (p.stderr or "")
    failed = "FAILED" in out or "can't find file" in out or "No file to patch" in out
    return p.returncode == 0 and not failed, out


def split_segments(lines):
    """Return [(segment_header, [hunk, hunk, ...]), ...] plus the leading preamble."""
    preamble = []
    segments = []
    head, hunks, cur = [], [], None
    started = False

    for ln in lines:
        if ln.startswith("diff --git ") or (ln.startswith("--- ") and not started and not head):
            if head or hunks or cur:
                if cur:
                    hunks.append(cur)
                segments.append((head, hunks))
            head, hunks, cur = [ln], [], None
            started = True
            continue
        if not started:
            preamble.append(ln)
            continue
        if ln.startswith("@@ "):
            if cur:
                hunks.append(cur)
            cur = [ln]
            continue
        if cur is not None:
            cur.append(ln)
        else:
            head.append(ln)

    if cur:
        hunks.append(cur)
    if head or hunks:
        segments.append((head, hunks))
    return preamble, segments


def render(preamble, segments):
    buf = list(preamble)
    for head, hunks in segments:
        buf.extend(head)
        for h in hunks:
            buf.extend(h)
    return "".join(buf)


def main():
    if len(sys.argv) != 4:
        sys.exit("usage: make_susfs_patch.py <upstream.patch> <kernel_tree> <output.patch>")
    src, tree, out = sys.argv[1], sys.argv[2], sys.argv[3]
    if not os.path.isfile(src) or not os.path.isdir(tree):
        sys.exit("::error::upstream patch or kernel tree missing")

    with open(src, encoding="utf-8", errors="surrogateescape") as f:
        lines = f.readlines()

    preamble, segments = split_segments(lines)
    total = sum(len(h) for _, h in segments)
    print(f"upstream: {len(segments)} file segments / {total} hunks")

    ok, log = dry_run("".join(lines), tree)
    if ok:
        print("upstream patch applies clean as-is; dropping 0 hunks")
        with open(out, "w", encoding="utf-8", errors="surrogateescape") as f:
            f.writelines(lines)
        return

    dropped = 0
    kept_segments = []
    for head, hunks in segments:
        seg_text = "".join(preamble + head + [x for h in hunks for x in h])
        seg_ok, seg_log = dry_run(seg_text, tree)
        if seg_ok:
            kept_segments.append((head, hunks))
            continue
        print("segment needs adaptation:", (head[0] if head else "?").strip())
        good = []
        for h in hunks:
            one_ok, _ = dry_run("".join(preamble + head + h), tree)
            if one_ok:
                good.append(h)
            else:
                dropped += 1
                print("  dropping hunk:", h[0].strip())
        if not good:
            sys.exit("::error::every hunk of a segment failed; refusing to emit a partial patch")
        kept_segments.append((head, good))

    final = render(preamble, kept_segments)
    ok2, log2 = dry_run(final, tree)
    if not ok2:
        sys.stderr.write(log2[-4000:])
        sys.exit("::error::reassembled patch still fails dry-run")
    with open(out, "w", encoding="utf-8", errors="surrogateescape") as f:
        f.write(final)

    remain = sum(len(h) for _, h in kept_segments)
    print(f"adapted: {total} -> {remain} hunks (dropped {dropped}), dry-run rc=0")
    if dropped == 0:
        print("NOTE: whole-patch dry-run failed but no single hunk failed; check log above")


if __name__ == "__main__":
    main()
