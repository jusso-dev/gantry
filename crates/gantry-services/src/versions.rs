//! Which of two versions is newer. Every package ecosystem has rules of its own: `1.0-p1` is a patch
//! for `1.0` in PHP, comes before `1.0` in npm, and is no version at all in Python.

use std::cmp::Ordering;

/// Compare two versions by the rules of an ecosystem, as `sbom_vuln` names it. A version that breaks
/// them is compared in a general way.
pub(crate) fn compare(ecosystem: &str, a: &str, b: &str) -> Ordering {
    let by_rules = match ecosystem {
        "npm" | "cargo" | "golang" | "nuget" => compare_parsed(a, b, SemVer::parse),
        "pypi" => compare_parsed(a, b, Pep440::parse),
        "maven" => Some(maven::compare(a, b)),
        "composer" => compare_parsed(a, b, Php::parse),
        "rubygems" => compare_parsed(a, b, Gem::parse),
        _ => None,
    };
    by_rules.unwrap_or_else(|| crate::sbom_vuln::compare_versions(a, b))
}

fn compare_parsed<T: Ord>(a: &str, b: &str, parse: fn(&str) -> Option<T>) -> Option<Ordering> {
    Some(parse(a.trim())?.cmp(&parse(b.trim())?))
}

/// Digits of any length, compared as a number.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
struct Number(usize, String);

impl Number {
    fn parse(digits: &str) -> Option<Self> {
        let is_number = !digits.is_empty() && digits.bytes().all(|b| b.is_ascii_digit());
        let digits = digits.trim_start_matches('0');
        is_number.then(|| Self(digits.len(), digits.to_string()))
    }

    fn zero() -> Self {
        Self(0, String::new())
    }

    fn is_zero(&self) -> bool {
        self.0 == 0
    }
}

fn without_trailing_zeros(mut release: Vec<Number>) -> Vec<Number> {
    while release.last().is_some_and(Number::is_zero) {
        release.pop();
    }
    release
}

/// `1.2.3-rc.1+build`, <https://semver.org>. Also takes fewer or more than three numbers.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct SemVer {
    release: Vec<Number>,
    /// Sorts after every pre-release.
    is_final: bool,
    pre: Vec<Identifier>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Identifier {
    Number(Number),
    Text(String),
}

impl SemVer {
    fn parse(text: &str) -> Option<Self> {
        let text = text.strip_prefix(['v', 'V', '=']).unwrap_or(text);
        let text = text.split('+').next()?;
        let (release, pre) = match text.split_once('-') {
            Some((release, pre)) => (release, Some(pre)),
            None => (text, None),
        };
        let release: Option<Vec<_>> = release.split('.').map(Number::parse).collect();
        let pre = pre.map_or_else(Vec::new, |pre| {
            pre.split('.')
                .map(|part| match Number::parse(part) {
                    Some(number) => Identifier::Number(number),
                    None => Identifier::Text(part.to_string()),
                })
                .collect()
        });
        Some(Self {
            release: without_trailing_zeros(release?),
            is_final: pre.is_empty(),
            pre,
        })
    }
}

/// Python, <https://peps.python.org/pep-0440/>.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Pep440 {
    epoch: Number,
    release: Vec<Number>,
    /// `a`, `b`, and `rc` are 1 to 3. A `dev` release of the version itself comes before them, and
    /// the version after.
    pre: (u8, Number),
    post: Option<Number>,
    /// Without `dev` sorts after with it.
    dev: (bool, Number),
    local: Vec<Identifier>,
}

impl Pep440 {
    fn parse(text: &str) -> Option<Self> {
        let text = text.to_ascii_lowercase();
        let text = text.strip_prefix('v').unwrap_or(&text);
        let (text, local) = match text.split_once('+') {
            Some((text, local)) => (text, Some(local)),
            None => (text, None),
        };
        let (epoch, text) = match text.split_once('!') {
            Some((epoch, text)) => (Number::parse(epoch)?, text),
            None => (Number::zero(), text),
        };
        let end = text
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(text.len());
        let release = text[..end].trim_end_matches('.');
        let mut rest = &text[release.len()..];
        let release: Option<Vec<_>> = release.split('.').map(Number::parse).collect();

        let pre = take_word(
            &mut rest,
            &[
                ("alpha", 1),
                ("beta", 2),
                ("preview", 3),
                ("pre", 3),
                ("rc", 3),
                ("a", 1),
                ("b", 2),
                ("c", 3),
            ],
        );
        let mut post = take_word(&mut rest, &[("post", 0), ("rev", 0), ("r", 0)]).map(|p| p.1);
        if let (None, Some(digits)) = (&post, rest.strip_prefix('-')) {
            let end = digits
                .find(|c: char| !c.is_ascii_digit())
                .unwrap_or(digits.len());
            if end > 0 {
                post = Number::parse(&digits[..end]);
                rest = &digits[end..];
            }
        }
        let dev = take_word(&mut rest, &[("dev", 0)]).map(|d| d.1);
        if !rest.is_empty() {
            return None;
        }
        let local = local.map_or_else(Vec::new, |local| {
            local
                .split(['.', '-', '_'])
                .map(|part| match Number::parse(part) {
                    Some(number) => Identifier::Number(number),
                    None => Identifier::Text(part.to_string()),
                })
                .collect()
        });
        let pre = match pre {
            Some(pre) => pre,
            None if post.is_none() && dev.is_some() => (0, Number::zero()),
            None => (4, Number::zero()),
        };
        Some(Self {
            epoch,
            release: without_trailing_zeros(release?),
            pre,
            post,
            dev: (dev.is_none(), dev.unwrap_or(Number::zero())),
            // A number sorts after a word here.
            local: local
                .into_iter()
                .map(|part| match part {
                    Identifier::Number(n) => Identifier::Text(format!("~{:09}{}", n.0, n.1)),
                    text => text,
                })
                .collect(),
        })
    }
}

/// Take one of `words` off the start, with a separator before it, and a number after it.
fn take_word(rest: &mut &str, words: &[(&str, u8)]) -> Option<(u8, Number)> {
    let separators = ['.', '-', '_'];
    let text = rest.strip_prefix(separators).unwrap_or(rest);
    let (word, rank) = words.iter().find(|(word, _)| text.starts_with(word))?;
    let after = &text[word.len()..];
    let digits = after.strip_prefix(separators).unwrap_or(after);
    let end = digits
        .find(|c: char| !c.is_ascii_digit())
        .unwrap_or(digits.len());
    if end == 0 {
        *rest = after;
        return Some((*rank, Number::zero()));
    }
    *rest = &digits[end..];
    Some((*rank, Number::parse(&digits[..end])?))
}

/// Composer: PHP's `version_compare` after missing numbers were filled in.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Php {
    release: Vec<Number>,
    parts: Vec<PhpPart>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum PhpPart {
    Dev,
    Alpha,
    Beta,
    Candidate,
    /// Where one version ends and the other goes on.
    End,
    Number(Number),
    Patch,
}

impl Php {
    fn parse(text: &str) -> Option<Self> {
        let text = text.to_ascii_lowercase();
        let text = text.strip_prefix('v').unwrap_or(&text);
        let text = text.split('+').next()?;
        let end = text
            .find(|c: char| !c.is_ascii_digit() && c != '.')
            .unwrap_or(text.len());
        let release: Option<Vec<_>> = text[..end]
            .trim_end_matches('.')
            .split('.')
            .map(Number::parse)
            .collect();
        let mut parts = Vec::new();
        let mut rest = text[end..].trim_start_matches(['.', '-', '_']);
        while !rest.is_empty() {
            let is_digit = rest.starts_with(|c: char| c.is_ascii_digit());
            let end = rest
                .find(|c: char| c.is_ascii_digit() != is_digit || matches!(c, '.' | '-' | '_'))
                .unwrap_or(rest.len());
            parts.push(match &rest[..end] {
                digits if is_digit => PhpPart::Number(Number::parse(digits)?),
                "dev" => PhpPart::Dev,
                "alpha" | "a" => PhpPart::Alpha,
                "beta" | "b" => PhpPart::Beta,
                "rc" => PhpPart::Candidate,
                "patch" | "pl" | "p" => PhpPart::Patch,
                "stable" if parts.is_empty() => {
                    rest = "";
                    continue;
                }
                _ => return None,
            });
            rest = rest[end..].trim_start_matches(['.', '-', '_']);
        }
        parts.push(PhpPart::End);
        Some(Self {
            release: without_trailing_zeros(release?),
            parts,
        })
    }
}

/// RubyGems: any part with a letter makes a pre-release.
#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Gem {
    parts: Vec<GemPart>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord)]
enum GemPart {
    Text(String),
    /// Where one version ends and the other goes on. The same as zero.
    Number(Number),
}

impl Gem {
    fn parse(text: &str) -> Option<Self> {
        let text = text.replace('-', ".pre.");
        let mut parts = Vec::new();
        let mut rest = text.as_str();
        while let Some(first) = rest.chars().next() {
            let is_digit = first.is_ascii_digit();
            let end = rest
                .find(|c: char| c.is_ascii_digit() != is_digit || c == '.')
                .unwrap_or(rest.len());
            if first == '.' {
                rest = &rest[1..];
                continue;
            }
            let part = &rest[..end];
            parts.push(if is_digit {
                GemPart::Number(Number::parse(part)?)
            } else if part.bytes().all(|b| b.is_ascii_alphabetic()) {
                GemPart::Text(part.to_string())
            } else {
                return None;
            });
            rest = &rest[end..];
        }
        // Zeros before the first letter and at the end do not count.
        let zero = GemPart::Number(Number::zero());
        let letters = parts
            .iter()
            .position(|p| matches!(p, GemPart::Text(_)))
            .unwrap_or(parts.len());
        let mut pre = parts.split_off(letters);
        for part in [&mut parts, &mut pre] {
            while part.last() == Some(&zero) {
                part.pop();
            }
        }
        parts.append(&mut pre);
        parts.push(zero);
        Some(Self { parts })
    }
}

/// Maven's `ComparableVersion`.
mod maven {
    use std::cmp::Ordering;

    use super::Number;

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Item {
        Number(Number),
        Text(String),
        /// A word and a number, such as `rc1`.
        Combined(String, Number),
        List(Vec<Item>),
    }

    pub(super) fn compare(a: &str, b: &str) -> Ordering {
        compare_lists(&parse(a), &parse(b))
    }

    fn parse(version: &str) -> Vec<Item> {
        let version = version.trim().to_ascii_lowercase();
        // The lists that are still open, from the outermost to the innermost.
        let mut open: Vec<Vec<Item>> = vec![Vec::new()];
        let mut start = 0;
        let mut is_digit = false;
        let mut is_combined = false;
        let bytes = version.as_bytes();
        let nest = |open: &mut Vec<Vec<Item>>| {
            if open.last().is_some_and(|list| !list.is_empty()) {
                open.push(Vec::new());
            }
        };
        let add = |open: &mut Vec<Vec<Item>>, item: Item| {
            if let Some(list) = open.last_mut() {
                list.push(item);
            }
        };
        for (at, byte) in bytes.iter().enumerate() {
            match byte {
                b'.' => {
                    let item = if at == start {
                        Item::Number(Number::zero())
                    } else {
                        parse_item(is_combined, is_digit, &version[start..at])
                    };
                    add(&mut open, item);
                    is_combined = false;
                    start = at + 1;
                }
                b'-' => {
                    if at == start {
                        add(&mut open, Item::Number(Number::zero()));
                    } else {
                        // `rc-1` is `rc1`.
                        if !is_digit && bytes.get(at + 1).is_some_and(u8::is_ascii_digit) {
                            is_combined = true;
                            continue;
                        }
                        add(
                            &mut open,
                            parse_item(is_combined, is_digit, &version[start..at]),
                        );
                    }
                    start = at + 1;
                    nest(&mut open);
                    is_combined = false;
                }
                b'0'..=b'9' => {
                    if !is_digit && at > start {
                        is_combined = true;
                        nest(&mut open);
                    }
                    is_digit = true;
                }
                _ => {
                    if is_digit && at > start {
                        add(
                            &mut open,
                            parse_item(is_combined, true, &version[start..at]),
                        );
                        start = at;
                        nest(&mut open);
                        is_combined = false;
                    }
                    is_digit = false;
                }
            }
        }
        if version.len() > start {
            if !is_digit {
                nest(&mut open);
            }
            add(
                &mut open,
                parse_item(is_combined, is_digit, &version[start..]),
            );
        }
        while open.len() > 1 {
            let inner = normalized(open.pop().unwrap_or_default());
            add(&mut open, Item::List(inner));
        }
        normalized(open.pop().unwrap_or_default())
    }

    fn parse_item(is_combined: bool, is_digit: bool, text: &str) -> Item {
        if is_combined {
            let text = text.replace('-', "");
            let digits = text.trim_start_matches(|c: char| !c.is_ascii_digit());
            let word = &text[..text.len() - digits.len()];
            let word = match word {
                "a" => "alpha",
                "b" => "beta",
                "m" => "milestone",
                word => alias(word),
            };
            let number = Number::parse(digits).unwrap_or(Number::zero());
            return Item::Combined(word.to_string(), number);
        }
        match Number::parse(text) {
            Some(number) if is_digit => Item::Number(number),
            _ => Item::Text(alias(text).to_string()),
        }
    }

    fn alias(word: &str) -> &str {
        match word {
            "cr" => "rc",
            "ga" | "final" | "release" => "",
            word => word,
        }
    }

    /// Leave out what makes no difference, such as the zero in `1.0`.
    fn normalized(mut items: Vec<Item>) -> Vec<Item> {
        for index in (0..items.len()).rev() {
            let is_null = match &items[index] {
                Item::Number(number) => number.is_zero(),
                Item::Text(word) => word.is_empty(),
                Item::Combined(..) => false,
                Item::List(list) => list.is_empty(),
            };
            if is_null {
                let next = items.get(index + 1);
                if next.is_none() || matches!(next, Some(Item::Text(_) | Item::List(_))) {
                    items.remove(index);
                }
            } else if !matches!(items[index], Item::List(_)) {
                break;
            }
        }
        items
    }

    /// Where a word stands among those that have a meaning. All others come after them.
    fn rank(word: &str) -> (usize, &str) {
        const KNOWN: [&str; 7] = ["alpha", "beta", "milestone", "rc", "snapshot", "", "sp"];
        match KNOWN.iter().position(|known| *known == word) {
            Some(position) => (position, ""),
            None => (KNOWN.len(), word),
        }
    }

    fn compare_lists(a: &[Item], b: &[Item]) -> Ordering {
        for index in 0..a.len().max(b.len()) {
            let order = match (a.get(index), b.get(index)) {
                (Some(a), b) => compare_items(a, b),
                (None, Some(b)) => compare_items(b, None).reverse(),
                (None, None) => Ordering::Equal,
            };
            if order.is_ne() {
                return order;
            }
        }
        Ordering::Equal
    }

    fn compare_items(a: &Item, b: Option<&Item>) -> Ordering {
        use Item::*;
        match (a, b) {
            (Number(a), None) => {
                if a.is_zero() {
                    Ordering::Equal
                } else {
                    Ordering::Greater
                }
            }
            (Text(a), None) | (Combined(a, _), None) => rank(a).cmp(&rank("")),
            (List(a), None) => a
                .iter()
                .map(|item| compare_items(item, None))
                .find(|order| order.is_ne())
                .unwrap_or(Ordering::Equal),
            (Number(a), Some(Number(b))) => a.cmp(b),
            (Number(_), Some(_)) => Ordering::Greater,
            (_, Some(Number(_))) => Ordering::Less,
            (Text(a), Some(Text(b))) => rank(a).cmp(&rank(b)),
            (Text(a), Some(Combined(b, _))) => rank(a).cmp(&rank(b)).then(Ordering::Less),
            (Combined(a, _), Some(Text(b))) => rank(a).cmp(&rank(b)).then(Ordering::Greater),
            (Combined(a, n), Some(Combined(b, m))) => rank(a).cmp(&rank(b)).then(n.cmp(m)),
            (Text(_) | Combined(..), Some(List(_))) => Ordering::Less,
            (List(_), Some(Text(_) | Combined(..))) => Ordering::Greater,
            (List(a), Some(List(b))) => compare_lists(a, b),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(serde::Deserialize)]
    struct Case {
        ecosystem: String,
        a: String,
        b: String,
        order: i8,
    }

    /// `scripts/version_order_cases.py` made the cases.
    #[test]
    fn versions_are_ordered_as_their_own_tools_do_it() {
        let cases = match std::env::var("GANTRY_VERSION_CASES") {
            Ok(path) => std::fs::read_to_string(path).unwrap(),
            Err(_) => include_str!("../tests/fixtures/version_order.jsonl").to_string(),
        };
        let mut wrong = Vec::new();
        let mut count = 0;
        for line in cases.lines() {
            let case: Case = serde_json::from_str(line).unwrap();
            count += 1;
            let ours = compare(&case.ecosystem, &case.a, &case.b);
            let theirs = case.order.cmp(&0);
            if ours != theirs || compare(&case.ecosystem, &case.b, &case.a) != theirs.reverse() {
                let Case {
                    ecosystem, a, b, ..
                } = case;
                wrong.push(format!(
                    "{ecosystem}: {a} and {b} are {theirs:?}, not {ours:?}"
                ));
            }
        }
        assert!(count >= 200, "only {count} cases");
        let some = wrong[..wrong.len().min(40)].join("\n");
        assert!(
            wrong.is_empty(),
            "{} of {count} are wrong:\n{some}",
            wrong.len()
        );
    }
}
