//! Fuzzy match sederhana (subsequence + bonus prefix/kontigu). Cepat untuk 5.000 host.

/// Skor > 0 jika `query` adalah subsequence dari `text` (case-insensitive).
pub fn fuzzy_score(query: &str, text: &str) -> Option<i32> {
    if query.is_empty() {
        return Some(1);
    }
    let q: Vec<char> = query.to_lowercase().chars().filter(|c| !c.is_whitespace()).collect();
    let t: Vec<char> = text.to_lowercase().chars().collect();
    if q.is_empty() {
        return Some(1);
    }
    let mut score = 0i32;
    let mut qi = 0;
    let mut prev_match: Option<usize> = None;
    for (ti, &c) in t.iter().enumerate() {
        if qi < q.len() && c == q[qi] {
            score += 10;
            if ti == 0 {
                score += 15;
            } else if !t[ti - 1].is_alphanumeric() {
                score += 8;
            }
            if prev_match == Some(ti.wrapping_sub(1)) {
                score += 12;
            }
            prev_match = Some(ti);
            qi += 1;
        }
    }
    if qi < q.len() {
        return None;
    }
    if t.len() == q.len() {
        score += 50;
    }
    Some(score - (t.len() as i32 - q.len() as i32).max(0) / 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_prefix_and_contiguous_higher() {
        assert!(fuzzy_score("web", "web-prod-1").unwrap() > fuzzy_score("web", "w-e-b").unwrap());
        assert!(fuzzy_score("wp1", "web-prod-1").is_some());
        assert!(fuzzy_score("xyz", "web-prod-1").is_none());
        assert!(fuzzy_score("WEB", "web").unwrap() > fuzzy_score("web", "webserver").unwrap());
    }

    #[test]
    fn fast_enough_for_5000_hosts() {
        let hosts: Vec<String> =
            (0..5000).map(|i| format!("server-{i}.prod.example.com 10.0.{}.{}", i / 256, i % 256)).collect();
        let t0 = std::time::Instant::now();
        let n = hosts.iter().filter(|h| fuzzy_score("srv42prod", h).is_some()).count();
        let ms = t0.elapsed().as_millis();
        assert!(n > 0);
        assert!(ms < 50 * 4, "fuzzy 5000 host butuh {ms} ms"); // debug build: longgar 4x
    }
}
