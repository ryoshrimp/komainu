#!/usr/bin/env python3
"""Fill the suite configuration template: replaces @NAME@ with the value.

usage: render.py TEMPLATE OUT NAME=VALUE ...   (@FILE: the file's text, trimmed; @@FILE: the same, escaped for a JSON string)
Standard library only.
"""
import json
import sys


def main():
    template, out, *pairs = sys.argv[1:]
    text = open(template).read()
    for pair in pairs:
        name, value = pair.split("=", 1)
        if value.startswith("@@"):
            value = json.dumps(open(value[2:]).read().strip())[1:-1]
        elif value.startswith("@"):
            value = open(value[1:]).read().strip()
        text = text.replace(f"@{name}@", value)
    open(out, "w").write(text)


main()
