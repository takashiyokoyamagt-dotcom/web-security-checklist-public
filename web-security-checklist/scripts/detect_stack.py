#!/usr/bin/env python3
"""Detect the stack used from the files in the target directory (default: current) and list the paths of the
matching references/lang/*.md on standard output (stdlib only).
Usage: detect_stack.py [target directory]
The exit code is always 0. The .sh is a thin wrapper that calls this file. DB detection changed from the old bash
version in P4 (word boundaries, Pipfile and kts).
Runs on Linux, Windows and macOS. Python 3.9+."""

from __future__ import annotations

import os
import re
import sys

# Simple detection of DB use. Words are delimited by alphanumeric boundaries (P4: the old .sh matched substrings and fired on the pg in "upgrade").
# Digits after the word are allowed (mysql2, psycopg2, sqlite3). The separators "-", "/" and "@" are boundaries (pg-promise, @prisma/client, data-jpa)
DB_WORDS = (
    "pg", "postgres", "postgresql", "mysql", "mariadb", "sqlite", "better-sqlite", "mongodb", "mongoose",
    "prisma", "typeorm", "sequelize", "knex", "drizzle-orm", "mikro-orm",
    "sqlalchemy", "django", "psycopg", "asyncpg", "pymysql", "peewee", "pymongo", "tortoise-orm",
    "jpa", "hibernate", "jdbc", "mybatis", "jooq",
)
DB_RE = re.compile(
    rb"(?<![A-Za-z0-9])(?:" + b"|".join(re.escape(w.encode()) for w in DB_WORDS) + rb")\d*(?![A-Za-z0-9])",
    re.IGNORECASE,
)
# Files to check (P4: Pipfile and build.gradle.kts are checked too)
DB_FILES = ("package.json", "requirements.txt", "pyproject.toml", "Pipfile", "pom.xml", "build.gradle",
            "build.gradle.kts")


def _isfile(target, name):
    return os.path.isfile(os.path.join(target, name))


def _any_file_matches(target):
    for name in DB_FILES:
        path = os.path.join(target, name)
        try:
            with open(path, "rb") as f:
                if DB_RE.search(f.read()):
                    return True
        except OSError:
            continue  # missing, unreadable or a directory: ignored, like grep's 2>/dev/null
    return False


def detect(target, script_dir):
    """Returns (lines for standard output, lines for standard error)"""
    lang_dir = script_dir + "/../references/lang"
    out, err = [], []
    found = False

    if _isfile(target, "package.json") or _isfile(target, "tsconfig.json"):
        out.append(f"nodejs-typescript: {lang_dir}/nodejs-typescript.md")
        found = True
    if any(_isfile(target, n) for n in ("requirements.txt", "pyproject.toml", "Pipfile")):
        out.append(f"python: {lang_dir}/python.md")
        found = True
    if any(_isfile(target, n) for n in ("pom.xml", "build.gradle", "build.gradle.kts")):
        out.append(f"java: {lang_dir}/java.md")
        found = True
    if _any_file_matches(target):
        out.append(f"database: {script_dir}/../references/checklists/database/_index.md")
    if not found:
        err.append(
            "unknown_stack: no matching language-specific reference was found. "
            "Decide based on the principles in references/checklists/principles.md."
        )
    return out, err


def main(argv):
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", newline="\n")
        except (AttributeError, ValueError):
            pass
    target = argv[0] if argv and argv[0] else "."  # ${1:-.}
    script_dir = os.path.dirname(os.path.abspath(__file__))
    out, err = detect(target, script_dir)
    for line in out:
        print(line)
    for line in err:
        print(line, file=sys.stderr)
    sys.stdout.flush()
    sys.stderr.flush()
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
