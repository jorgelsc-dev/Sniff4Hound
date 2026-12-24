//! Multi-pattern literal matcher (Python `ahocorasick.py`).
//!
//! The monitor catalog carries tens of thousands of `payload_contains`
//! literals; this answers "which of them occur in this text" in one pass
//! instead of one substring search per monitor. It works on UTF-8 bytes,
//! which finds exactly the same substrings as matching characters.

use std::collections::VecDeque;

const NONE: u32 = u32::MAX;

pub struct AhoCorasick {
    /// Sorted (byte, child) edges of each node.
    children: Vec<Vec<(u8, u32)>>,
    fail: Vec<u32>,
    /// Pattern ending at this node, or NONE.
    terminal: Vec<u32>,
    /// Nearest node down the fail chain that ends a pattern, or NONE.
    output: Vec<u32>,
    patterns: usize,
}

impl AhoCorasick {
    /// Builds the automaton; pattern `i` of `patterns` is reported as `i`.
    /// Empty patterns never match; a repeated pattern keeps its first index.
    pub fn new<S: AsRef<str>>(patterns: &[S]) -> AhoCorasick {
        let mut ac = AhoCorasick {
            children: vec![Vec::new()],
            fail: vec![0],
            terminal: vec![NONE],
            output: vec![NONE],
            patterns: 0,
        };
        for (index, pattern) in patterns.iter().enumerate() {
            let bytes = pattern.as_ref().as_bytes();
            if bytes.is_empty() {
                continue;
            }
            let mut node = 0usize;
            for &b in bytes {
                node = match ac.child(node, b) {
                    Some(next) => next,
                    None => {
                        let next = ac.children.len() as u32;
                        ac.children.push(Vec::new());
                        ac.fail.push(0);
                        ac.terminal.push(NONE);
                        ac.output.push(NONE);
                        let edges = &mut ac.children[node];
                        let at = edges.partition_point(|(e, _)| *e < b);
                        edges.insert(at, (b, next));
                        next as usize
                    }
                };
            }
            if ac.terminal[node] == NONE {
                ac.terminal[node] = index as u32;
                ac.patterns += 1;
            }
        }
        ac.link();
        ac
    }

    fn child(&self, node: usize, b: u8) -> Option<usize> {
        let edges = &self.children[node];
        edges
            .binary_search_by_key(&b, |(e, _)| *e)
            .ok()
            .map(|i| edges[i].1 as usize)
    }

    fn link(&mut self) {
        let mut queue = VecDeque::new();
        for &(_, child) in &self.children[0] {
            self.fail[child as usize] = 0;
            queue.push_back(child as usize);
        }
        while let Some(node) = queue.pop_front() {
            let edges = self.children[node].clone();
            for (b, child) in edges {
                let child = child as usize;
                queue.push_back(child);
                let mut f = self.fail[node] as usize;
                let target = loop {
                    if let Some(next) = self.child(f, b) {
                        break next;
                    }
                    if f == 0 {
                        break 0;
                    }
                    f = self.fail[f] as usize;
                };
                self.fail[child] = target as u32;
                self.output[child] = if self.terminal[target] != NONE {
                    target as u32
                } else {
                    self.output[target]
                };
            }
        }
    }

    pub fn pattern_count(&self) -> usize {
        self.patterns
    }

    /// Indexes of every pattern that occurs in `text`, each once, in no
    /// particular order.
    pub fn search(&self, text: &str) -> Vec<u32> {
        let mut found = Vec::new();
        if self.patterns == 0 {
            return found;
        }
        // Output nodes already reported: the walk down a chain stops at the
        // first one seen, so each node is visited once per search.
        let mut seen = std::collections::HashSet::new();
        let mut node = 0usize;
        for &b in text.as_bytes() {
            loop {
                if let Some(next) = self.child(node, b) {
                    node = next;
                    break;
                }
                if node == 0 {
                    break;
                }
                node = self.fail[node] as usize;
            }
            let mut at = if self.terminal[node] != NONE {
                node as u32
            } else {
                self.output[node]
            };
            while at != NONE && seen.insert(at) {
                found.push(self.terminal[at as usize]);
                at = self.output[at as usize];
            }
        }
        found
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(ac: &AhoCorasick, text: &str) -> Vec<u32> {
        let mut v = ac.search(text);
        v.sort();
        v
    }

    #[test]
    fn finds_overlapping_and_nested_patterns() {
        let ac = AhoCorasick::new(&["he", "she", "his", "hers", "", "she"]);
        assert_eq!(ac.pattern_count(), 4);
        assert_eq!(found(&ac, "ushers"), [0, 1, 3]);
        assert_eq!(found(&ac, "his"), [2]);
        assert!(ac.search("xyz").is_empty());
        let unicode = AhoCorasick::new(&["café", "fé"]);
        assert_eq!(found(&unicode, "un café"), [0, 1]);
    }

    #[test]
    fn agrees_with_substring_search() {
        let patterns = [
            "/etc/passwd",
            "union select",
            "cmd.exe",
            "a",
            "aa",
            "passwd",
        ];
        let ac = AhoCorasick::new(&patterns);
        for text in [
            "get /etc/passwd http",
            "aaa",
            "x' union select 1",
            "nothing",
            "",
        ] {
            let mut expected: Vec<u32> = patterns
                .iter()
                .enumerate()
                .filter(|(_, p)| text.contains(*p))
                .map(|(i, _)| i as u32)
                .collect();
            expected.sort();
            assert_eq!(found(&ac, text), expected, "{text}");
        }
    }
}
