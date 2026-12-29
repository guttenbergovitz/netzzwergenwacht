//! Deterministic feature-hash and loopback-only HTTP embedding models on Rig contracts.

use std::net::IpAddr;

use rig_core::embeddings::{Embedding, EmbeddingError, EmbeddingModel};
use serde::Deserialize;

/// Dimensionality of the deterministic feature-hash vector space.
pub const FEATURE_HASH_DIMS: usize = 4096;

/// Timeout applied to a single HTTP embedder request.
pub const HTTP_EMBEDDER_TIMEOUT_SECS: u64 = 3;

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "are", "as", "at", "be", "by", "for", "from", "in", "is", "it", "of", "on",
    "or", "that", "the", "this", "to", "with", "list", "inspect", "check", "query", "tool",
];

/// Deterministic FNV-1a 64-bit hash used for feature indexing and stable fingerprints.
#[must_use]
pub fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for b in bytes {
        hash ^= u64::from(*b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Returns a stable 16-character lowercase hex fingerprint of `text`.
#[must_use]
pub fn fnv1a_hex(text: &str) -> String {
    format!("{:016x}", fnv1a64(text.as_bytes()))
}

fn tokens(text: &str) -> Vec<String> {
    let lower = text.to_ascii_lowercase();
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .filter_map(|raw| {
            let w = raw.trim();
            if w.len() <= 1 || STOP_WORDS.contains(&w) {
                return None;
            }
            if w.len() > 4 && w.ends_with('s') && !w.ends_with("ss") {
                Some(w[..w.len() - 1].to_owned())
            } else {
                Some(w.to_owned())
            }
        })
        .collect()
}

fn bucket_for_bytes(bytes: &[u8], dims: usize) -> usize {
    let len_u64 = u64::try_from(dims).unwrap_or(u64::MAX).max(1);
    usize::try_from(fnv1a64(bytes) % len_u64).unwrap_or(0)
}

fn sparse_counts(text: &str, dims: usize) -> Vec<(usize, f64)> {
    let toks = tokens(text);
    let mut counts: std::collections::BTreeMap<usize, f64> = std::collections::BTreeMap::new();
    let mut prev: Option<&str> = None;
    for t in &toks {
        let ub = bucket_for_bytes(t.as_bytes(), dims);
        *counts.entry(ub).or_insert(0.0) += 1.0;
        if let Some(p) = prev {
            let pair = format!("{p}\u{1f}{t}");
            let bb = bucket_for_bytes(pair.as_bytes(), dims);
            *counts.entry(bb).or_insert(0.0) += 0.5;
        }
        prev = Some(t.as_str());
    }
    counts.into_iter().collect()
}

fn vector_from_counts(counts: &[(usize, f64)], idf: &[f64], dims: usize) -> Vec<f64> {
    let mut vec = vec![0.0f64; dims];
    for &(bucket, tf) in counts {
        if bucket < dims && tf > 0.0 {
            let w = idf.get(bucket).copied().filter(|v| *v > 0.0).unwrap_or(1.0);
            vec[bucket] = (1.0 + tf.ln()) * w;
        }
    }
    let norm: f64 = vec.iter().map(|v| v * v).sum::<f64>().sqrt();
    if norm <= f64::EPSILON {
        vec[0] = 1.0;
    } else {
        for v in &mut vec {
            *v /= norm;
        }
    }
    vec
}

/// Computes an L2-normalised unweighted feature-hash vector (used for tests/defaults).
#[must_use]
pub fn feature_hash_vector(text: &str, dims: usize) -> Vec<f64> {
    let dims = dims.max(1);
    vector_from_counts(&sparse_counts(text, dims), &[], dims)
}

/// Pure-Rust deterministic embedding model implementing Rig's `EmbeddingModel`.
///
/// Uses signed-free positive feature hashing over stemmed unigrams and bigrams with
/// corpus IDF weights computed from the static catalogue documentation. Vectors are
/// positive and non-zero so cosine similarity has exact zero floor for disjoint texts.
#[derive(Debug, Clone, Default)]
pub struct FeatureHashEmbedder {
    idf: std::sync::Arc<[f64]>,
}

impl FeatureHashEmbedder {
    /// Builds an embedder whose IDF weights are estimated on the supplied static documents.
    #[must_use]
    pub fn with_corpus_idf(doc_texts: &[String], dims: usize) -> Self {
        let dims = dims.max(1);
        let n_docs = f64::from(u32::try_from(doc_texts.len()).unwrap_or(u32::MAX));
        let mut df = vec![0u32; dims];
        for text in doc_texts {
            for (bucket, _) in sparse_counts(text, dims) {
                if bucket < dims {
                    df[bucket] = df[bucket].saturating_add(1);
                }
            }
        }
        let idf: Vec<f64> = df
            .into_iter()
            .map(|count| ((n_docs + 1.0) / (f64::from(count) + 1.0)).ln() + 1.0)
            .collect();
        Self {
            idf: std::sync::Arc::from(idf),
        }
    }

    /// Embeds one text synchronously into an L2-normalised IDF-weighted vector.
    #[must_use]
    pub fn embed_one(&self, text: &str) -> Vec<f64> {
        if self.idf.is_empty() {
            return feature_hash_vector(text, FEATURE_HASH_DIMS);
        }
        vector_from_counts(
            &sparse_counts(text, FEATURE_HASH_DIMS),
            &self.idf,
            FEATURE_HASH_DIMS,
        )
    }
}

impl EmbeddingModel for FeatureHashEmbedder {
    const MAX_DOCUMENTS: usize = 256;
    type Client = ();

    fn make(_client: &Self::Client, _model: impl Into<String>, _dims: Option<usize>) -> Self {
        Self::default()
    }

    fn ndims(&self) -> usize {
        FEATURE_HASH_DIMS
    }

    fn embed_texts(
        &self,
        texts: impl IntoIterator<Item = String> + rig_core::wasm_compat::WasmCompatSend,
    ) -> impl std::future::Future<Output = Result<Vec<Embedding>, EmbeddingError>>
    + rig_core::wasm_compat::WasmCompatSend {
        let out: Vec<Embedding> = texts
            .into_iter()
            .map(|text| Embedding {
                vec: self.embed_one(&text),
                document: text,
            })
            .collect();
        std::future::ready(Ok(out))
    }
}

/// Wire format for a loopback HTTP embedding endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpEmbedderApi {
    /// Ollama native `POST {base}/api/embed` (`{"model", "input": [..]}` -> `{"embeddings": [[..]]}`).
    Ollama,
    /// OpenAI-compatible `POST {base}/v1/embeddings` (`{"model", "input": [..]}` -> `{"data": [{"embedding": [..]}]}`).
    OpenAiCompatible,
}

/// Loopback-only HTTP embedder client (for example a local Ollama daemon).
///
/// Queries and catalogue documents are embedded through this endpoint, so only loopback
/// hosts are accepted: public hosted endpoints could receive text derived from audited
/// pages in model-written queries and are rejected at construction.
#[derive(Clone)]
pub struct HttpEmbeddingClient {
    base_url: String,
    model: String,
    api: HttpEmbedderApi,
    client: reqwest::Client,
    expected_dims: std::sync::Arc<std::sync::atomic::AtomicUsize>,
}

impl HttpEmbeddingClient {
    /// Constructs a loopback-only client after validating scheme, credentials and host.
    ///
    /// # Errors
    ///
    /// Returns [`super::types::ToolCatalogueError::InvalidEmbedderConfig`] when `base_url`
    /// is not a valid credential-free HTTP(S) URL on a loopback host or `reqwest` cannot
    /// build the client.
    pub fn new(
        base_url: &str,
        model: impl Into<String>,
        api: HttpEmbedderApi,
    ) -> Result<Self, super::types::ToolCatalogueError> {
        use super::types::ToolCatalogueError;

        crate::config::validate_endpoint("embedder_base_url", base_url)
            .map_err(|e| ToolCatalogueError::InvalidEmbedderConfig(e.to_string()))?;
        let parsed = url::Url::parse(base_url)
            .map_err(|e| ToolCatalogueError::InvalidEmbedderConfig(e.to_string()))?;
        if !is_loopback_host(&parsed) {
            return Err(ToolCatalogueError::InvalidEmbedderConfig(
                "embedder base URL must be loopback (127.0.0.0/8, ::1 or localhost) so tool queries never leave the host"
                    .to_owned(),
            ));
        }
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_secs(HTTP_EMBEDDER_TIMEOUT_SECS))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map_err(|e| ToolCatalogueError::InvalidEmbedderConfig(e.to_string()))?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_owned(),
            model: model.into(),
            api,
            client,
            expected_dims: std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0)),
        })
    }

    /// Embeds a batch of texts over the loopback endpoint and validates vector dimensions.
    ///
    /// # Errors
    ///
    /// Returns a human-readable reason string on transport failure, non-2xx status,
    /// malformed JSON, mismatched batch size or inconsistent/non-finite vectors.
    pub async fn embed_batch(&self, texts: &[String]) -> Result<Vec<Vec<f64>>, String> {
        if texts.is_empty() {
            return Ok(Vec::new());
        }
        let endpoint = match self.api {
            HttpEmbedderApi::Ollama => format!("{}/api/embed", self.base_url),
            HttpEmbedderApi::OpenAiCompatible => format!("{}/v1/embeddings", self.base_url),
        };
        let body = serde_json::to_vec(&serde_json::json!({ "model": self.model, "input": texts }))
            .map_err(|e| e.to_string())?;
        let bytes = self
            .client
            .post(&endpoint)
            .header("content-type", "application/json")
            .header("accept", "application/json")
            .body(body)
            .send()
            .await
            .map_err(|e| e.to_string())?
            .error_for_status()
            .map_err(|e| e.to_string())?
            .bytes()
            .await
            .map_err(|e| e.to_string())?;

        let raw_vecs: Vec<Vec<f64>> = match self.api {
            HttpEmbedderApi::Ollama => {
                #[derive(Deserialize)]
                struct OllamaBody {
                    embeddings: Vec<Vec<f64>>,
                }
                serde_json::from_slice::<OllamaBody>(&bytes)
                    .map_err(|e| e.to_string())?
                    .embeddings
            }
            HttpEmbedderApi::OpenAiCompatible => {
                #[derive(Deserialize)]
                struct Datum {
                    embedding: Vec<f64>,
                }
                #[derive(Deserialize)]
                struct OpenAiBody {
                    data: Vec<Datum>,
                }
                serde_json::from_slice::<OpenAiBody>(&bytes)
                    .map_err(|e| e.to_string())?
                    .data
                    .into_iter()
                    .map(|d| d.embedding)
                    .collect()
            }
        };

        if raw_vecs.len() != texts.len() {
            return Err(format!(
                "embedder returned {} vectors for {} input texts",
                raw_vecs.len(),
                texts.len()
            ));
        }
        let first_len = raw_vecs.first().map_or(0, Vec::len);
        if first_len == 0 {
            return Err("embedder returned empty vectors".to_owned());
        }
        for vec in &raw_vecs {
            if vec.len() != first_len || vec.iter().any(|v| !v.is_finite()) {
                return Err("embedder returned inconsistent or non-finite vectors".to_owned());
            }
        }
        self.expected_dims
            .store(first_len, std::sync::atomic::Ordering::Relaxed);
        Ok(raw_vecs)
    }
}

fn is_loopback_host(url: &url::Url) -> bool {
    let Some(host) = url.host_str() else {
        return false;
    };
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

/// Embedder used by the catalogue's primary Rig vector index (feature-hash or loopback HTTP).
#[derive(Clone)]
pub enum CatalogueEmbedder {
    /// Deterministic pure-Rust feature-hash embedder.
    FeatureHash(FeatureHashEmbedder),
    /// Loopback HTTP neural embedder.
    Http(HttpEmbeddingClient),
}

impl EmbeddingModel for CatalogueEmbedder {
    const MAX_DOCUMENTS: usize = 64;
    type Client = ();

    fn make(_client: &Self::Client, _model: impl Into<String>, _dims: Option<usize>) -> Self {
        Self::FeatureHash(FeatureHashEmbedder::default())
    }

    fn ndims(&self) -> usize {
        match self {
            Self::FeatureHash(e) => e.ndims(),
            Self::Http(c) => {
                let dims = c.expected_dims.load(std::sync::atomic::Ordering::Relaxed);
                if dims == 0 { 1024 } else { dims }
            }
        }
    }

    async fn embed_texts(
        &self,
        texts: impl IntoIterator<Item = String> + rig_core::wasm_compat::WasmCompatSend,
    ) -> Result<Vec<Embedding>, EmbeddingError> {
        match self {
            Self::FeatureHash(e) => e.embed_texts(texts).await,
            Self::Http(c) => {
                let list: Vec<String> = texts.into_iter().collect();
                let vecs = c.embed_batch(&list).await.map_err(|msg| {
                    EmbeddingError::DocumentError(Box::new(std::io::Error::other(msg)))
                })?;
                Ok(list
                    .into_iter()
                    .zip(vecs)
                    .map(|(document, vec)| Embedding { document, vec })
                    .collect())
            }
        }
    }
}
