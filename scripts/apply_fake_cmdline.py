#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Build-time /proc/cmdline + /proc/bootconfig spoof injector.

Why this exists
---------------
Upstream SUSFS has CONFIG_KSU_SUSFS_SPOOF_CMDLINE_OR_BOOTCONFIG, but it keeps
ONE fake buffer and hooks only ONE /proc file per kernel flavour:
  * non-GKI branch -> fs/proc/cmdline.c
  * GKI 6.6 branch -> fs/proc/bootconfig.c
On a GKI device /proc/cmdline therefore still leaks the real
`module_blacklist=...`, `verifiedbootstate=orange`, etc.

This script adds a second, independent, compile-time buffer for
/proc/cmdline and a compile-time default for /proc/bootconfig.  Both are
driven by the workflow inputs, so the spoof is baked into Image:
  * no userspace module, no ksud supercall, no manager SAF picker needed
  * survives safe mode (safe mode only disables userspace modules)
  * PID 1 (init) is deliberately excluded so ro.boot.* props and the
    real module_blacklist= keep working during first-stage init.
"""
import os
import sys

MAX = 8191  # keep in sync with SUSFS_FAKE_CMDLINE_OR_BOOTCONFIG_SIZE


def die(msg):
    print("::error::[fake-proc] " + msg)
    sys.exit(1)


def make_literal(s):
    """Simpler, correct literal builder."""
    parts = []
    for line in s.split("\n"):
        esc = []
        for ch in line:
            o = ord(ch)
            if ch == "\\":
                esc.append("\\\\")
            elif ch == '"':
                esc.append('\\"')
            elif ch == "\t":
                esc.append("\\t")
            elif ch == "\r":
                esc.append("\\r")
            elif 32 <= o < 127:
                esc.append(ch)
            elif o < 32:
                esc.append("\\x%02x" % o)
            else:
                esc.append(ch)
        parts.append("".join(esc))
    # every line except the last gets an explicit trailing \n
    body = ""
    for i, p in enumerate(parts):
        body += '    "' + p
        if i < len(parts) - 1:
            body += '\\n"\n'
        else:
            if not s.endswith("\n"):
                body += '\\n'
            body += '"\n'
    return body


def hook_source(path, sig_fragment, which, root):
    full = os.path.join(root, path)
    if not os.path.isfile(full):
        die("missing %s (SUSFS patch not applied?)" % path)
    with open(full, "r", encoding="utf-8", errors="replace") as f:
        lines = f.read().splitlines(keepends=True)

    if any("susfs_builtin_fake_show" in l for l in lines):
        print("[fake-proc] %s already hooked" % path)
        return

    idx = None
    for i, l in enumerate(lines):
        if sig_fragment in l and "static int" in l:
            idx = i
            break
    if idx is None:
        die("cannot find show() in %s; first 25 lines:\n%s" %
            (path, "".join(lines[:25])))
    if idx + 1 >= len(lines) or lines[idx + 1].strip() != "{":
        die("unexpected layout after show() in %s: %r" % (path, lines[idx:idx + 3]))

    ins = [
        "\t/* builtin fake cmdline/bootconfig (fs/susfs_builtin_fake.c) */\n",
        "\textern int susfs_builtin_fake_show(struct seq_file *m, int which);\n",
        "\tif (susfs_builtin_fake_show(m, %d))\n" % which,
        "\t\treturn 0;\n",
    ]
    lines[idx + 2:idx + 2] = ins
    with open(full, "w", encoding="utf-8") as f:
        f.writelines(lines)
    print("[fake-proc] hooked %s (which=%d)" % (path, which))


C_SRC = r'''// SPDX-License-Identifier: GPL-2.0
/*
 * Builtin /proc/cmdline + /proc/bootconfig spoof.
 * Generated at build time from the workflow inputs.
 *
 * Two independent buffers, because GKI wants a *bootconfig*-formatted
 * (key = "value" per line) file while /proc/cmdline is a single
 * space-separated line.  Upstream SUSFS only ships one buffer.
 *
 * PID 1 (init) is intentionally excluded: it derives ro.boot.* props and
 * the real module_blacklist= from /proc/cmdline during first stage.
 * Everything else (including `su -c cat /proc/cmdline`) sees the fake.
 */
#include <linux/seq_file.h>
#include <linux/sched.h>
#include <linux/cred.h>
#include <linux/compiler.h>
#include <linux/string.h>
#include "susfs_builtin_fake_data.h"

int susfs_builtin_fake_show(struct seq_file *m, int which)
{
	const char *s;
	size_t n;

	if (unlikely(current->pid == 1))
		return 0;

	s = which ? susfs_builtin_fake_bootconfig : susfs_builtin_fake_cmdline;
	if (!s[0])
		return 0;

	seq_puts(m, s);
	n = strlen(s);
	if (n && s[n - 1] != '\n')
		seq_putc(m, '\n');
	return 1;
}
'''


def main():
    mode = (os.environ.get("SPOOF_MODE") or "off").strip().lower()
    if mode == "off":
        print("[fake-proc] off: nothing injected")
        return

    root = os.environ.get("KSU_ROOT") or "."
    builtin_dir = os.environ.get("BUILTIN_DIR") or "."

    SEP = "-----BOOTCONFIG-----"
    custom_raw = os.environ.get("FAKE_TEXTS") or ""

    def load(kind):
        if mode == "custom":
            if SEP not in custom_raw:
                die("SPOOF_MODE=custom 但 FAKE_TEXTS 缺少分隔行 %s" % SEP)
            a, b = custom_raw.split(SEP, 1)
            return (a if kind == "cmdline" else b).strip("\n") + "\n"
        p = os.path.join(builtin_dir, "config", "fake_%s.txt" % kind)
        if not os.path.isfile(p):
            die("builtin template missing: %s" % p)
        with open(p, "r", encoding="utf-8") as f:
            return f.read()

    cmdline = load("cmdline")
    bootconfig = load("bootconfig")

    for name, text in (("cmdline", cmdline), ("bootconfig", bootconfig)):
        if "\x00" in text:
            die("FAKE_TEXTS 中 %s 段含 NUL" % name.upper())
        b = len(text.encode("utf-8"))
        if b == 0:
            die("FAKE_TEXTS 中 %s 段为空" % name.upper())
        if b >= MAX:
            die("FAKE_TEXTS 中 %s 段太大 (%d bytes, max %d)" % (name.upper(), b, MAX - 1))
        if not text.endswith("\n"):
            text += "\n"
        if name == "cmdline":
            cmdline = text
        else:
            bootconfig = text
        print("[fake-proc] %s: %d bytes, %d lines" %
              (name, len(text.encode("utf-8")), text.count("\n")))

    if "module_blacklist=" in cmdline:
        print("::warning::[fake-proc] fake cmdline still contains module_blacklist= "
              "-- detectors can still see it")

    fs = os.path.join(root, "fs")
    if not os.path.isdir(fs):
        die("kernel fs/ not found at %s" % fs)

    hdr = (
        "/* Generated by scripts/apply_fake_cmdline.py -- do not edit. */\n"
        "#ifndef _SUSFS_BUILTIN_FAKE_DATA_H\n"
        "#define _SUSFS_BUILTIN_FAKE_DATA_H\n\n"
        "static const char susfs_builtin_fake_cmdline[] =\n"
        + make_literal(cmdline) + ";\n\n"
        "static const char susfs_builtin_fake_bootconfig[] =\n"
        + make_literal(bootconfig) + ";\n\n"
        "#endif\n"
    )
    with open(os.path.join(fs, "susfs_builtin_fake_data.h"), "w", encoding="utf-8") as f:
        f.write(hdr)
    with open(os.path.join(fs, "susfs_builtin_fake.c"), "w", encoding="utf-8") as f:
        f.write(C_SRC)

    mk = os.path.join(fs, "Makefile")
    with open(mk, "r", encoding="utf-8", errors="replace") as f:
        mk_text = f.read()
    if "susfs_builtin_fake.o" not in mk_text:
        with open(mk, "a", encoding="utf-8") as f:
            f.write("\n# builtin cmdline/bootconfig spoof\nobj-y += susfs_builtin_fake.o\n")
        print("[fake-proc] fs/Makefile += susfs_builtin_fake.o")

    hook_source("fs/proc/cmdline.c", "cmdline_proc_show(struct seq_file", 0, root)
    hook_source("fs/proc/bootconfig.c", "boot_config_proc_show(struct seq_file", 1, root)

    print("[fake-proc] done. cmdline head: %s" % cmdline[:160].replace("\n", "\\n"))
    print("[fake-proc] done. bootconfig head: %s" % bootconfig[:160].replace("\n", "\\n"))


if __name__ == "__main__":
    main()
