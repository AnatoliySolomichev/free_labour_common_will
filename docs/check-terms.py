#!/usr/bin/env python3
"""Проверка слов по словарю проекта (docs/glossary.md).

Правило (CLAUDE.md, раздел «Словарь проекта»): одна вещь — одно слово.
Слова, которые писать перестали, перечислены шаблонами в таблице раздела
«Проверка» словаря (glossary.md §11). Скрипт ищет их в документах и в
исходниках и называет строку и замену.

В таблицу слово попадает, когда из документов оно уже убрано, поэтому
любая находка — новое нарушение, а не старый долг.

Запуск:  python3 docs/check-terms.py        (из корня проекта)
Код возврата: 0 — всё чисто, 1 — есть находки, 2 — словарь не разобран.
"""

import glob
import re
import sys

GLOSSARY = 'docs/glossary.md'
SECTION = re.compile(r'^##\s+11\.\s')
NEXT_SECTION = re.compile(r'^##\s')
ROW = re.compile(r'^\|\s*`(.+?)`\s*\|\s*(.+?)\s*\|\s*$')

DOC_GLOBS = ('docs/**/*.md', 'docs/**/*.sh', 'CLAUDE.md')
SRC_GLOB = 'modules/**/*'
SRC_EXT = ('.cpp', '.h', '.hpp', '.cc', '.md')


def load_patterns(path):
    """Шаблоны из таблицы раздела «Проверка»: [(regex, чем заменить)]."""
    patterns, inside = [], False
    for line in open(path, encoding='utf-8'):
        if SECTION.match(line):
            inside = True
            continue
        if inside and NEXT_SECTION.match(line):
            break
        m = ROW.match(line) if inside else None
        if m:
            patterns.append((re.compile(m.group(1)), m.group(2)))
    return patterns


def main():
    patterns = load_patterns(GLOSSARY)
    if not patterns:
        print(f'{GLOSSARY}: в разделе «Проверка» нет ни одного шаблона')
        return 2

    files = []
    for g in DOC_GLOBS:
        files += glob.glob(g, recursive=True)
    files += [p for p in glob.glob(SRC_GLOB, recursive=True) if p.endswith(SRC_EXT)]
    files = sorted(set(f for f in files if f != GLOSSARY))

    found = 0
    for path in files:
        try:
            lines = open(path, encoding='utf-8', errors='replace').read().split('\n')
        except IsADirectoryError:
            continue
        for lineno, line in enumerate(lines, 1):
            for rx, instead in patterns:
                for m in rx.finditer(line):
                    found += 1
                    print(f'{path}:{lineno}: «{m.group(0)}» — писать: {instead}')

    if found:
        print(f'\nСлов не по словарю: {found}. Шаблоны — {GLOSSARY}, раздел «Проверка».')
        return 1
    print(f'Словарь: {len(patterns)} шаблон(а), {len(files)} файл(ов) — чисто.')
    return 0


if __name__ == '__main__':
    sys.exit(main())
