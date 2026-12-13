//! M3: retrieval. A deterministic hashing embedder (no model needed) behind a trait, plus a
//! brute-force cosine index. Swap `Embedder` for a local embedding model when available.

pub trait Embedder: Send + Sync {
    fn embed(&self, text: &str) -> Vec<f32>;
}

pub struct HashEmbedder {
    dim: usize,
}

impl Default for HashEmbedder {
    fn default() -> Self {
        Self { dim: 384 }
    }
}

fn fnv(s: &str) -> u64 {
    s.bytes().fold(0xcbf29ce484222325, |h, b| {
        (h ^ u64::from(b)).wrapping_mul(0x100000001b3)
    })
}

impl Embedder for HashEmbedder {
    fn embed(&self, text: &str) -> Vec<f32> {
        let mut v = vec![0f32; self.dim];
        let lower = text.to_lowercase();
        let words: Vec<&str> = lower
            .split(|c: char| !c.is_alphanumeric())
            .filter(|w| w.len() > 1)
            .collect();
        for w in words
            .iter()
            .copied()
            .chain(words.windows(2).map(|_| "").filter(|s| !s.is_empty()))
        {
            let h = fnv(w);
            let sign = if (h >> 63) & 1 == 0 { 1.0 } else { -1.0 };
            v[(h as usize) % self.dim] += sign;
        }
        let n = v.iter().map(|x| x * x).sum::<f32>().sqrt();
        if n > 0.0 {
            v.iter_mut().for_each(|x| *x /= n);
        }
        v
    }
}

#[derive(Debug, Clone)]
pub struct Hit {
    pub id: String,
    pub kind: String,
    pub score: f32,
}

#[derive(Default)]
pub struct Index {
    items: Vec<(String, String, Vec<f32>)>,
}

impl Index {
    pub fn upsert(&mut self, id: &str, kind: &str, vec: Vec<f32>) {
        self.items.retain(|(i, _, _)| i != id);
        self.items.push((id.into(), kind.into(), vec));
    }

    pub fn search(&self, q: &[f32], k: usize) -> Vec<Hit> {
        let mut hits: Vec<Hit> = self
            .items
            .iter()
            .map(|(id, kind, v)| Hit {
                id: id.clone(),
                kind: kind.clone(),
                score: v.iter().zip(q).map(|(a, b)| a * b).sum(),
            })
            .filter(|h| h.score > 0.05)
            .collect();
        hits.sort_by(|a, b| b.score.total_cmp(&a.score));
        hits.truncate(k);
        hits
    }
}
