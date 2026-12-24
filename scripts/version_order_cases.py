#!/usr/bin/env python3
"""Make pairs of versions, and record which one is newer for the tools of each package ecosystem.

`crates/gantry-services/src/versions.rs` compares its own answers with the result. To renew the cases that
are checked in, or to try many more:

    python3 scripts/version_order_cases.py 1 60 > crates/gantry-services/tests/fixtures/version_order.jsonl
    python3 scripts/version_order_cases.py 2 5000 > /tmp/versions.jsonl
    GANTRY_VERSION_CASES=/tmp/versions.jsonl cargo test -p gantry-services --lib versions

The arguments are the seed and the number of pairs for each ecosystem. Needs Python's `packaging` (the
copy in pip will do), and the commands `npm`, `php`, `ruby`, `java`, and `mvn`.
"""
import glob
import json
import os
import random
import shutil
import subprocess
import sys

try:
    from packaging.version import InvalidVersion, Version
except ImportError:
    from pip._vendor.packaging.version import InvalidVersion, Version

# What versions of each ecosystem look like: beginnings, and endings.
SHAPES = {
    "npm": (["1", "1.0", "1.0.0", "1.2.3", "1.10.0", "2.0.0", "0.0.1"],
            ["", "", "-alpha", "-alpha.1", "-alpha.beta", "-beta.2", "-beta.11", "-rc.1", "-rc1", "-rc10", "-1", "+build", "-0", "-x.7.z"]),
    "pypi": (["1", "1.0", "1.0.0", "1.1", "1.10", "2.0", "1!0.5", "2024.1"],
             ["", "", "a1", "b2", "rc1", "rc10", ".dev1", "a1.dev3", ".post1", "-1", ".post1.dev2", "-alpha.1", "_beta2", "c1", "+local.1", "+local.a", "rev2", ".RC1", "alpha"]),
    "maven": (["1", "1.0", "1.0.0", "1.1", "1.10", "2.0", "9.4.0", "31.1", "0"],
              ["", "", "-SNAPSHOT", "-alpha-1", "-beta2", "-M1", "-RC1", "-rc-2", ".Final", ".RELEASE", ".GA", "-jre", "-android", ".v20161208", "-sp1", ".CR1", "-1", "-redhat-00001", ".SP2", "-b01", "a1", "-20040616", ".1-2", "-xyz"]),
    "composer": (["1.0", "1.0.0", "1.1", "1.10", "2.4.6", "2.4.0", "v2.0.0"],
                 ["", "", "-p1", "-p12", "-patch2", "-pl3", "-beta1", "-beta.2", "-alpha", "-RC1", "RC2", "-dev", "-rc10", "a1", "b3"]),
    "rubygems": (["1", "1.0", "1.0.0", "1.1", "1.10", "2.0", "4.2.5.1"],
                 ["", "", ".rc1", ".pre", ".beta2", ".a", ".b10", "-1", "-x86", ".rc.1", ".pre.2", ".0.0"]),
}

NODE = """const semver = require(process.argv[2]);
const fs = require('fs');
for (const line of fs.readFileSync(0, 'utf8').trim().split('\\n')) {
  const [a, b] = JSON.parse(line).map((v) => semver.coerce(v, { includePrerelease: true, loose: false }) && semver.parse(v));
  console.log(a && b ? semver.compare(a, b) : 'x');
}"""
PHP = """while ($line = fgets(STDIN)) {
  [$a, $b] = array_map(function ($v) {
    $v = preg_replace('/^v/', '', $v);
    preg_match('/^([0-9.]+)(.*)$/', $v, $m);
    $n = explode('.', $m[1]);
    while (count($n) < 4) $n[] = '0';
    return implode('.', $n) . $m[2];
  }, json_decode($line));
  echo version_compare($a, $b), "\\n";
}"""
RUBY = """require 'json'
STDIN.each_line { |l| a, b = JSON.parse(l).map { |v| Gem::Version.new(v) }; puts(a <=> b) }"""
JAVA = """import org.apache.maven.artifact.versioning.ComparableVersion;
class Order { public static void main(String[] x) {
  var in = new java.util.Scanner(System.in);
  while (in.hasNextLine()) { var v = in.nextLine().split(" ");
    System.out.println(Integer.signum(new ComparableVersion(v[0]).compareTo(new ComparableVersion(v[1])))); } } }"""


def run(command, pairs, line=json.dumps):
    text = "\n".join(line(pair) for pair in pairs) + "\n"
    done = subprocess.run(command, input=text, capture_output=True, text=True, check=True)
    return [None if answer == "x" else int(answer) for answer in done.stdout.split()]


def python_order(pair):
    try:
        a, b = map(Version, pair)
    except InvalidVersion:
        return None
    return (a > b) - (a < b)


def order(ecosystem, pairs):
    if ecosystem == "npm":
        modules = subprocess.run(["npm", "root", "-g"], capture_output=True, text=True, check=True).stdout.strip()
        return run(["node", "-e", NODE.replace("argv[2]", "argv[1]"), f"{modules}/npm/node_modules/semver"], pairs)
    if ecosystem == "pypi":
        return [python_order(pair) for pair in pairs]
    if ecosystem == "composer":
        return run(["php", "-r", PHP], pairs)
    if ecosystem == "rubygems":
        return run(["ruby", "-e", RUBY], pairs)
    home = os.path.dirname(os.path.dirname(os.path.realpath(shutil.which("mvn"))))
    jars = glob.glob(f"{home}/**/maven-artifact-*.jar", recursive=True) + glob.glob(f"{home}/**/*lang3*.jar", recursive=True)
    source = os.path.join(os.environ.get("TMPDIR", "/tmp"), "Order.java")
    with open(source, "w", encoding="utf-8") as file:
        file.write(JAVA)
    return run(["java", "-cp", ":".join(jars), source], pairs, " ".join)


def main():
    choose = random.Random(int(sys.argv[1]))
    for ecosystem, (beginnings, endings) in SHAPES.items():
        version = lambda: choose.choice(beginnings) + choose.choice(endings)
        pairs = [(version(), version()) for _ in range(int(sys.argv[2]))]
        for (a, b), answer in zip(pairs, order(ecosystem, pairs)):
            if answer is not None:
                print(json.dumps({"ecosystem": ecosystem, "a": a, "b": b, "order": answer}))


main()
