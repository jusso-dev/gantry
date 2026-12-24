#!/usr/bin/env python3
"""Make random YARA rules and files, and record what the original YARA finds.

`crates/gantry-services/tests/yara_reference.rs` compares Gantry's engine with the result. To renew the
cases that are checked in, or to try many more:

    python3 -m venv /tmp/yara && /tmp/yara/bin/pip install yara-python
    /tmp/yara/bin/python scripts/yara_reference_cases.py 1 600 > crates/gantry-services/tests/fixtures/yara_reference.jsonl
    /tmp/yara/bin/python scripts/yara_reference_cases.py 2 50000 > /tmp/cases.jsonl
    GANTRY_YARA_CASES=/tmp/cases.jsonl cargo test -p gantry-services --test yara_reference

The arguments are the seed and the number of cases.
"""
import base64
import json
import random
import sys

import yara

LETTERS = "abAB_1"
# Rules that say something about each other.
SOURCES = [
    'private rule a { strings: $x = "ab" condition: $x } rule b { condition: a and filesize < 9 }',
    'rule a { strings: $x = "ab" condition: $x } rule b { condition: not a }',
    'global rule a { condition: filesize > 3 } rule b { strings: $x = "a" condition: $x }',
    'global private rule a { condition: filesize > 3 } rule b { strings: $x = "a" condition: $x }',
    'rule b { strings: $x = "a" condition: $x } global rule a { strings: $y = "b" condition: #y > 1 }',
    'import "pe" rule a { strings: $ = "ab" $ = "1b" condition: 2 of them }',
    'rule a { strings: $ = "ab" $ = "1b" condition: for any of them : ( $ at 0 ) }',
    'rule a { strings: $x = "ab" private $y = "b" condition: $x or $y }',
]


class Rules:
    def __init__(self, seed):
        self.random = random.Random(seed)

    def some(self, *choices):
        return self.random.choice(choices)

    def number(self, low, high):
        return self.random.randint(low, high)

    def chance(self, probability):
        return self.random.random() < probability

    def word(self, low=2, high=4):
        return "".join(self.random.choice(LETTERS) for _ in range(self.number(low, high)))

    def text(self):
        kind = self.some("", "", "", "", "xor", "base64")
        if kind == "base64":
            return f'"{self.word(3, 5)}" {self.some("base64", "base64wide", "base64 base64wide")}'
        words = [w for w, p in (("wide", 0.3), ("ascii", 0.2), ("fullword", 0.3)) if self.chance(p)]
        if kind == "xor":
            words.append(self.some("xor", "xor", "xor(1-0x5f)", "xor(3)"))
        elif self.chance(0.25):
            words.append("nocase")
        return " ".join([f'"{self.word()}"', *words])

    def hex(self):
        parts = []
        length = self.number(2, 6)
        for index in range(length):
            is_inside = 0 < index < length - 1
            if is_inside and self.chance(0.5):
                part = self.some("??", "6?", "?1", "~61", "~?1", "( 61 | 62 31 )", "( 5f [1-2] 61 | ?1 )")
                part = self.some(part, "[1-3]", "[2]", "[0-2]", "[1-]", "[-]", "[0-70]", "[0-300]")
                if part[0] == "[" and parts[-1][0] == "[":
                    continue
                parts.append(part)
            else:
                parts.append("%02x" % ord(self.random.choice(LETTERS)))
        return "{ " + " ".join(parts) + " }"

    def pattern(self):
        repeat = self.some(("", "", "+", "*", "?", "{1,2}", "{2}", "{,2}"), ("", "+?", "*?", "??"))
        out = self.some("a", "b", "ab", "1", "\\_")
        for _ in range(self.number(1, 4)):
            out += self.some("a", "b", "A", "1", "[ab]", "[^a]", ".", "\\w", "\\d", "(a|b1)", "\\x61", "\\s", "\\W")
            out += self.random.choice(repeat)
        out = self.some("", "", "", "", "", "", "^", "\\b") + out + self.some("", "", "", "", "", "$")
        words = [w for w in ("nocase", "wide", "ascii", "fullword") if self.chance(0.17)]
        return " ".join([f"/{out}/{self.some('', '', 'i', 's', 'is')}", *words])

    def condition(self, names):
        name = lambda: self.random.choice(names)
        small = lambda high=9: self.number(0, high)
        compare = lambda: self.some("==", "!=", "<", "<=", ">", ">=")
        operator = lambda: self.some("+", "-", "*", "\\", "%", "&", "|", "^", "<<", ">>")
        value = lambda: self.some(
            str(small()), f"#{name()}", f"@{name()}", f"@{name()}[{self.number(1, 3)}]", f"!{name()}",
            f"!{name()}[2]", "filesize", f"uint8({small(40)})", f"int8({small()})", f"int16be({small()})",
            f"uint32({small()})", f"-{small()}", f"~{small()}", f"#{name()} in ({small(4)}..{small(30)})",
        )
        several = self.some("them", "($*)", f"(${name()})")
        how_many = self.some("any", "all", "none", "0", "1", "2", "50%", "34%", "(1+1)", f"#{name()}")
        about = self.some("$ at 0", "# > 1", "@ > 2", "! == 2", "$ in (1..9)", "@[2] < 9", "not $")
        numbered = self.some("uint8(i) == 0x61", f"i {compare()} 2", f"${name()} at i", f"@{name()}[i] > 4")
        return self.some(
            f"${name()}", f"${name()}", f"not ${name()}", f"#{name()} {compare()} {small(4)}",
            f"${name()} at {small(6)}", f"${name()} in ({small()}..{small(20)})",
            f"${name()} at filesize - {small()}", f"${name()} in (filesize - {small()}..filesize)",
            f"{how_many} of {several}", f"{how_many} of {several} in ({small()}..{small(30)})",
            f"{how_many} of {several} at {small(5)}", f"for {how_many} of {several} : ( {about} )",
            f"for {how_many} i in ({small(3)}..{self.some(str(small()), '#' + name())}) : ( {numbered} )",
            f"for {how_many} i in ({small()}, {small()}, filesize) : ( {numbered} )",
            f"{value()} {compare()} {value()}", f"not {value()} {compare()} {value()}",
            f"{value()} {operator()} {value()} {operator()} {value()} {compare()} {value()}",
            f"defined {self.some(f'uint8({small(40)})', f'@{name()}[2]', f'@{name()}')}",
            f"not (uint8({small(40)}) == 0x61)", f"filesize {compare()} {self.some('10', '20', '1KB')}",
        )

    def rule(self):
        if self.chance(0.04):
            return self.random.choice(SOURCES)
        names = [f"s{i}" for i in range(self.number(1, 3))]
        strings = " ".join(f"${n} = {self.some(self.text, self.text, self.hex, self.pattern)()}" for n in names)
        condition = f"({self.condition(names)})"
        while self.chance(0.4):
            condition += f" {self.some('and', 'or')} ({self.condition(names)})"
        # YARA refuses rules with strings that are not used.
        used = " and ".join(f"#{n} >= 0" for n in names)
        return f"rule r {{ strings: {strings} condition: ({condition}) and {used} }}"

    def file(self):
        out = b""
        while len(out) < self.some(0, 3, 10, 30, 60):
            text = self.word(1, 5).encode()
            kind = self.random.random()
            if kind < 0.2:
                text = text.decode().encode("utf-16le")
            elif kind < 0.3:
                key = self.number(1, 255)
                text = bytes(b ^ key for b in text)
            elif kind < 0.36:
                text = base64.b64encode(b"?" * self.number(0, 2) + text)
            elif kind < 0.45:
                text = bytes([self.some(0, 10, 13, 32, 255)])
            elif kind < 0.48:
                text = b".-" * self.number(30, 160)
            out += text + self.some(b"", b"", b" ")
        return out


def main():
    seed, wanted = int(sys.argv[1]), int(sys.argv[2])
    rules = Rules(seed)
    while wanted:
        source, data = rules.rule(), rules.file()
        try:
            found = yara.compile(source=source).match(data=data)
        except yara.Error:
            continue
        hits = [
            [m.rule, sorted({(s.identifier, i.offset) for s in m.strings for i in s.instances})] for m in found
        ]
        print(json.dumps({"rules": source, "file": data.hex(), "hits": hits}))
        wanted -= 1


main()
