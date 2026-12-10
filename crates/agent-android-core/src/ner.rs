//! 100% Pure-Rust Multilingual (Korean + English) Contextual NER PII detector
//! plus a WordPiece tokenizer and BIO tag span decoder ready for `ner_pii.onnx`.
//!
//! Zero external model downloads required: the contextual NER runs deterministically offline
//! for Korean/English person names in PII context, Korean street/lot addresses, Korean bank
//! account numbers, passports, and Korean driver-license numbers.

use std::cmp::Reverse;
use std::collections::HashMap;
use std::path::Path;
use std::sync::OnceLock;

use regex::Regex;
use unicode_normalization::UnicodeNormalization;

use crate::privacy::{PiiCategory, PiiSpan};

#[inline]
fn is_zero_width_or_ignorable(ch: char) -> bool {
    matches!(
        ch,
        '\u{200B}' | '\u{200C}' | '\u{200D}' | '\u{00AD}' | '\u{2060}' | '\u{FEFF}'
    )
}

fn normalize_with_orig_map(input: &str) -> (String, Vec<(usize, usize)>) {
    let mut norm = String::with_capacity(input.len());
    let mut map: Vec<(usize, usize)> = Vec::with_capacity(input.len());
    for (orig_start, ch) in input.char_indices() {
        let orig_end = orig_start + ch.len_utf8();
        if is_zero_width_or_ignorable(ch) {
            continue;
        }
        for nch in std::iter::once(ch).nfkc() {
            if is_zero_width_or_ignorable(nch) {
                continue;
            }
            let mut buf = [0u8; 4];
            let encoded = nch.encode_utf8(&mut buf);
            norm.push_str(encoded);
            for _ in 0..encoded.len() {
                map.push((orig_start, orig_end));
            }
        }
    }
    (norm, map)
}

fn map_norm_span(map: &[(usize, usize)], start: usize, end: usize) -> Option<(usize, usize)> {
    if start >= end || end > map.len() {
        return None;
    }
    let orig_start = map[start].0;
    let orig_end = map[end - 1].1;
    (orig_start < orig_end).then_some((orig_start, orig_end))
}

fn korean_name_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:수취인|받는\s*분|받는\s*사람|예금주|성명|이름|고객명|보내는\s*분|입금자|송금인|가입자)[ \t]*[:：\-]?[ \t]*([가-힣]{2,5})",
        )
        .unwrap()
    })
}

fn english_name_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)\b(?:account\s+holder|full\s+name|customer\s+name|recipient|holder|payee|beneficiary|sender)[ \t]*[:：\-]?[ \t]*([A-Za-z][A-Za-z.'\-]{1,24}(?:[ \t]+[A-Za-z][A-Za-z.'\-]{1,24}){0,2})",
        )
        .unwrap()
    })
}

fn korean_address_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:서울특별시|서울시|서울|부산광역시|부산시|부산|대구광역시|대구시|대구|인천광역시|인천시|인천|광주광역시|광주시|광주|대전광역시|대전시|대전|울산광역시|울산시|울산|세종특별자치시|세종시|세종|경기도|경기|강원특별자치도|강원도|강원|충청북도|충북|충청남도|충남|전북특별자치도|전라북도|전북|전라남도|전남|경상북도|경북|경상남도|경남|제주특별자치도|제주도|제주)(?:[ \t]+[가-힣0-9]{1,12}(?:시|군|구)){0,2}[ \t]+[가-힣0-9·\-]{1,20}(?:대로|번길|로|길|동|읍|면|가)[ \t]+\d{1,5}(?:-\d{1,5})?(?:번지|호)?(?:[ \t]+\d{1,4}(?:동|층|호))?",
        )
        .unwrap()
    })
}

fn korean_bank_account_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:KB국민은행|KB국민|국민은행|국민|신한은행|신한|우리은행|우리|하나은행|하나|NH농협은행|NH농협|농협은행|농협|NH|카카오뱅크|토스뱅크|케이뱅크|IBK기업은행|IBK기업|기업은행|기업|KB|SC제일은행|SC제일|SC|새마을금고|새마을|우체국|신협|수협|대구은행|부산은행|경남은행|광주은행|전북은행|제주은행|씨티은행|씨티)(?:은행|금고)?(?:[ \t]*(?:계좌번호|계좌))?[ \t]*[:：\-]?[ \t]*(\d(?:[\- ]?\d){9,13})",
        )
        .unwrap()
    })
}

fn korean_driver_license_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?:서울|부산|대구|인천|광주|대전|울산|경기|강원|충북|충남|전북|전남|경북|경남|제주|1[1-9]|2[0-8])-\d{2}-\d{6}-\d{2}",
        )
        .unwrap()
    })
}

fn korean_passport_standalone_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"\b(?:[MSRG]\d{8}|M\d{3}[A-Z]\d{4})\b").unwrap())
}

fn passport_context_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(
            r"(?i)(?:여권번호|여권|passport(?:\s*(?:no\.?|number|#))?)[ \t]*[:：\-]?[ \t]*([A-Z0-9]{6,10})\b",
        )
        .unwrap()
    })
}

fn is_non_name_placeholder(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    if trimmed.is_empty() {
        return true;
    }
    let lower = trimmed.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "none"
            | "null"
            | "na"
            | "n/a"
            | "unknown"
            | "enter"
            | "select"
            | "required"
            | "optional"
            | "name"
            | "holder"
            | "recipient"
            | "account"
    ) {
        return true;
    }
    matches!(
        trimmed,
        "입력"
            | "입력하세요"
            | "선택"
            | "선택하세요"
            | "없음"
            | "미정"
            | "미입력"
            | "확인"
            | "이름"
            | "성명"
            | "예금주"
            | "수취인"
            | "받는분"
            | "보내는분"
            | "고객명"
            | "변경"
            | "조회"
    )
}

fn has_clean_digit_boundaries(s: &str, start: usize, end: usize) -> bool {
    let prev_ok = s[..start]
        .chars()
        .next_back()
        .is_none_or(|c| !c.is_ascii_digit() && !c.is_ascii_alphanumeric());
    let next_ok = s[end..]
        .chars()
        .next()
        .is_none_or(|c| !c.is_ascii_digit() && !c.is_ascii_alphanumeric());
    prev_ok && next_ok
}

fn has_clean_trailing_digit_boundary(s: &str, end: usize) -> bool {
    s[end..].chars().next().is_none_or(|c| !c.is_ascii_digit())
}

/// Detect multilingual (Korean + English) contextual NER PII spans on NFKC-normalized text
/// mapped back to exact UTF-8 byte offsets in the original input via `orig_map`.
pub(crate) fn detect_contextual_ner_spans(norm: &str, orig_map: &[(usize, usize)]) -> Vec<PiiSpan> {
    let mut spans = Vec::new();

    // 1. Person names in Korean/English PII context (`수취인`/`받는분`/`예금주`/`성명`/`이름`/`고객명`/`보내는분`/`recipient`/`holder`/`account holder`/`full name`)
    for cap in korean_name_context_re().captures_iter(norm) {
        if let Some(m) = cap.get(1) {
            let val = m.as_str();
            if is_non_name_placeholder(val) {
                continue;
            }
            if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::PersonName,
                    priority: 2,
                });
            }
        }
    }
    for cap in english_name_context_re().captures_iter(norm) {
        if let Some(m) = cap.get(1) {
            let val = m.as_str();
            if is_non_name_placeholder(val) {
                continue;
            }
            if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::PersonName,
                    priority: 2,
                });
            }
        }
    }

    // 2. Korean street/lot addresses (`서울특별시`/`부산광역시`/`경기도`/... + `시/군/구` + `로/길/동/읍/면` + number)
    for m in korean_address_re().find_iter(norm) {
        let matched = m.as_str();
        // Verify at least one administrative subunit (`시`/`군`/`구`) OR Sejong special city is present.
        let is_sejong = matched.starts_with("세종");
        let has_admin_sub = matched.contains('시')
            && matched[matched.find('시').unwrap_or(0) + 3..]
                .chars()
                .any(|c| matches!(c, '시' | '군' | '구'))
            || matched.contains('구')
            || matched.contains('군');
        if !is_sejong && !has_admin_sub {
            continue;
        }
        if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::Address,
                priority: 2,
            });
        }
    }

    // 3. Korean bank account numbers (bank name + 10-14 digit account pattern)
    for cap in korean_bank_account_re().captures_iter(norm) {
        if let Some(m) = cap.get(1) {
            if !has_clean_trailing_digit_boundary(norm, m.end()) {
                continue;
            }
            let digit_count = m.as_str().chars().filter(|c| c.is_ascii_digit()).count();
            if !(10..=14).contains(&digit_count) {
                continue;
            }
            if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::BankAccount,
                    priority: 3,
                });
            }
        }
    }

    // 4. Korean driver-license numbers & passport numbers
    for m in korean_driver_license_re().find_iter(norm) {
        if !has_clean_digit_boundaries(norm, m.start(), m.end()) {
            continue;
        }
        if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::GovernmentId,
                priority: 2,
            });
        }
    }
    for m in korean_passport_standalone_re().find_iter(norm) {
        if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
            spans.push(PiiSpan {
                start,
                end,
                category: PiiCategory::GovernmentId,
                priority: 2,
            });
        }
    }
    for cap in passport_context_re().captures_iter(norm) {
        if let Some(m) = cap.get(1) {
            let digits = m.as_str().chars().filter(|c| c.is_ascii_digit()).count();
            if digits < 4 {
                continue;
            }
            if let Some((start, end)) = map_norm_span(orig_map, m.start(), m.end()) {
                spans.push(PiiSpan {
                    start,
                    end,
                    category: PiiCategory::GovernmentId,
                    priority: 2,
                });
            }
        }
    }

    spans
}

/// Standalone entrypoint for testing/invoking pure-Rust contextual NER PII detection.
pub fn detect_ner_spans(text: &str) -> Vec<PiiSpan> {
    if text.trim().is_empty() {
        return Vec::new();
    }
    let (norm, orig_map) = normalize_with_orig_map(text);
    if norm.trim().is_empty() {
        return Vec::new();
    }
    detect_contextual_ner_spans(&norm, &orig_map)
}

/// Token emitted by [`WordPieceTokenizer`] carrying its exact byte range in the source text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WordPieceToken {
    pub id: u32,
    pub token: String,
    pub byte_start: usize,
    pub byte_end: usize,
}

#[derive(Debug, Clone)]
struct UnigramData {
    /// `piece -> (token_id, log_prob_score)`
    pieces: HashMap<String, (u32, f64)>,
    metaspace: char,
    bos_token: String,
    eos_token: String,
    max_piece_bytes: usize,
}

/// Pure-Rust BERT WordPiece & XLM-RoBERTa SentencePiece Unigram tokenizer compatible with
/// `ner_pii.onnx` (`tokenizer.json` and `vocab.txt`).
#[derive(Debug, Clone)]
pub struct WordPieceTokenizer {
    vocab: HashMap<String, u32>,
    unk_token: String,
    unk_id: u32,
    cls_id: u32,
    sep_id: u32,
    lowercase: bool,
    max_input_chars_per_word: usize,
    unigram: Option<UnigramData>,
}

impl WordPieceTokenizer {
    /// Construct a tokenizer from newline-delimited `vocab.txt` content.
    pub fn from_vocab_str(vocab_txt: &str, lowercase: bool) -> Self {
        Self::from_vocab_lines(vocab_txt.lines(), lowercase)
    }

    /// Construct a tokenizer from an iterator of vocabulary tokens (index = token ID).
    pub fn from_vocab_lines<'a, I>(lines: I, lowercase: bool) -> Self
    where
        I: IntoIterator<Item = &'a str>,
    {
        let mut vocab = HashMap::new();
        for (idx, line) in lines.into_iter().enumerate() {
            let tok = line.trim_end_matches(&['\r', '\n'][..]);
            if !tok.is_empty() {
                vocab.entry(tok.to_string()).or_insert(idx as u32);
            }
        }
        Self::from_vocab_map(vocab, lowercase)
    }

    /// Construct a tokenizer from an explicit `token -> id` vocabulary map.
    pub fn from_vocab_map(vocab: HashMap<String, u32>, lowercase: bool) -> Self {
        let unk_token = "[UNK]".to_string();
        let unk_id = *vocab.get("[UNK]").unwrap_or(&0);
        let cls_id = *vocab.get("[CLS]").unwrap_or(&unk_id);
        let sep_id = *vocab.get("[SEP]").unwrap_or(&unk_id);
        Self {
            vocab,
            unk_token,
            unk_id,
            cls_id,
            sep_id,
            lowercase,
            max_input_chars_per_word: 100,
            unigram: None,
        }
    }

    /// Construct a tokenizer from a HuggingFace `tokenizer.json` string (`model.vocab`).
    ///
    /// Supports both WordPiece (`model.vocab` as JSON object `{token: id}`) and SentencePiece
    /// Unigram (`model.vocab` as JSON array `[[token, score], ...]`, e.g. XLM-RoBERTa).
    pub fn from_tokenizer_json_str(json_str: &str) -> Option<Self> {
        let parsed: serde_json::Value = serde_json::from_str(json_str).ok()?;
        let model = parsed.get("model")?;
        let vocab_val = model.get("vocab")?;

        if let Some(vocab_obj) = vocab_val.as_object() {
            let mut vocab = HashMap::with_capacity(vocab_obj.len());
            for (tok, id_val) in vocab_obj {
                if let Some(id) = id_val.as_u64().and_then(|v| u32::try_from(v).ok()) {
                    vocab.insert(tok.clone(), id);
                }
            }
            if vocab.is_empty() {
                return None;
            }
            let lowercase = parsed
                .get("normalizer")
                .and_then(|n| n.get("lowercase"))
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false);
            return Some(Self::from_vocab_map(vocab, lowercase));
        }

        // Unigram / SentencePiece (`model.vocab` is `[[token, score], ...]`).
        let vocab_arr = vocab_val.as_array()?;
        if vocab_arr.is_empty() {
            return None;
        }
        let mut vocab = HashMap::with_capacity(vocab_arr.len());
        let mut pieces = HashMap::with_capacity(vocab_arr.len());
        let mut max_piece_bytes = 0usize;
        for (idx, entry) in vocab_arr.iter().enumerate() {
            let pair = entry.as_array()?;
            let tok = pair.first()?.as_str()?;
            let score = pair
                .get(1)
                .and_then(serde_json::Value::as_f64)
                .unwrap_or(0.0);
            let id = u32::try_from(idx).ok()?;
            vocab.insert(tok.to_string(), id);
            if !tok.is_empty() {
                max_piece_bytes = max_piece_bytes.max(tok.len());
                pieces.insert(tok.to_string(), (id, score));
            }
        }
        if let Some(added) = parsed
            .get("added_tokens")
            .and_then(serde_json::Value::as_array)
        {
            for item in added {
                if let (Some(id), Some(content)) = (
                    item.get("id")
                        .and_then(serde_json::Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok()),
                    item.get("content").and_then(serde_json::Value::as_str),
                ) {
                    vocab.entry(content.to_string()).or_insert(id);
                }
            }
        }
        if vocab.is_empty() {
            return None;
        }
        let unk_token = if vocab.contains_key("<unk>") {
            "<unk>"
        } else {
            "[UNK]"
        }
        .to_string();
        let unk_id = model
            .get("unk_id")
            .and_then(serde_json::Value::as_u64)
            .and_then(|v| u32::try_from(v).ok())
            .or_else(|| vocab.get(&unk_token).copied())
            .unwrap_or(3);
        let (bos_token, cls_id) = if let Some(&id) = vocab.get("<s>") {
            ("<s>".to_string(), id)
        } else {
            ("[CLS]".to_string(), *vocab.get("[CLS]").unwrap_or(&0))
        };
        let (eos_token, sep_id) = if let Some(&id) = vocab.get("</s>") {
            ("</s>".to_string(), id)
        } else {
            ("[SEP]".to_string(), *vocab.get("[SEP]").unwrap_or(&2))
        };
        let metaspace = extract_metaspace_char(&parsed).unwrap_or('\u{2581}');
        let lowercase = parsed
            .get("normalizer")
            .and_then(|n| n.get("lowercase"))
            .and_then(serde_json::Value::as_bool)
            .unwrap_or(false);

        Some(Self {
            vocab,
            unk_token,
            unk_id,
            cls_id,
            sep_id,
            lowercase,
            max_input_chars_per_word: 256,
            unigram: Some(UnigramData {
                pieces,
                metaspace,
                bos_token,
                eos_token,
                max_piece_bytes: max_piece_bytes.max(16),
            }),
        })
    }

    pub fn vocab_size(&self) -> usize {
        self.vocab.len()
    }

    /// Returns `true` when loaded from a SentencePiece Unigram `tokenizer.json` (e.g. XLM-RoBERTa).
    pub fn is_unigram(&self) -> bool {
        self.unigram.is_some()
    }

    /// Tokenize `text` into `[CLS] ... [SEP]` (WordPiece) or `<s> ... </s>` (Unigram) tokens
    /// capped at `max_tokens`, preserving exact UTF-8 byte offsets into `text`.
    pub fn tokenize(&self, text: &str, max_tokens: usize) -> Vec<WordPieceToken> {
        if let Some(ref uni) = self.unigram {
            return self.tokenize_unigram(text, max_tokens, uni);
        }
        let cap = max_tokens.max(2);
        let mut out = Vec::with_capacity(cap.min(128));
        out.push(WordPieceToken {
            id: self.cls_id,
            token: "[CLS]".to_string(),
            byte_start: 0,
            byte_end: 0,
        });

        let words = basic_tokenize_with_offsets(text);
        'outer: for (raw_word, w_start, w_end) in words {
            if out.len() + 1 >= cap {
                break;
            }
            let normalized: String = if self.lowercase {
                raw_word.nfkc().flat_map(|c| c.to_lowercase()).collect()
            } else {
                raw_word.nfkc().collect()
            };
            if normalized.is_empty() {
                continue;
            }
            if normalized.chars().count() > self.max_input_chars_per_word {
                out.push(WordPieceToken {
                    id: self.unk_id,
                    token: self.unk_token.clone(),
                    byte_start: w_start,
                    byte_end: w_end,
                });
                continue;
            }

            let mut sub_tokens: Vec<WordPieceToken> = Vec::new();
            let char_indices: Vec<(usize, char)> = normalized.char_indices().collect();
            let total_bytes = normalized.len();
            let mut byte_pos = 0usize;
            let mut bad = false;

            while byte_pos < total_bytes {
                let mut end_idx = char_indices.len();
                let mut found: Option<(u32, String, usize)> = None;
                while end_idx > 0 {
                    let end_byte = if end_idx == char_indices.len() {
                        total_bytes
                    } else {
                        char_indices[end_idx].0
                    };
                    if end_byte <= byte_pos {
                        break;
                    }
                    let slice = &normalized[byte_pos..end_byte];
                    let cand = if byte_pos == 0 {
                        slice.to_string()
                    } else {
                        format!("##{slice}")
                    };
                    if let Some(&id) = self.vocab.get(&cand) {
                        found = Some((id, cand, end_byte));
                        break;
                    }
                    end_idx -= 1;
                }
                match found {
                    Some((id, tok, next_byte)) => {
                        let (sb, eb) = map_subword_bytes(
                            &raw_word,
                            w_start,
                            w_end,
                            byte_pos,
                            next_byte,
                            total_bytes,
                        );
                        sub_tokens.push(WordPieceToken {
                            id,
                            token: tok,
                            byte_start: sb,
                            byte_end: eb,
                        });
                        byte_pos = next_byte;
                    }
                    None => {
                        bad = true;
                        break;
                    }
                }
            }

            if bad || sub_tokens.is_empty() {
                out.push(WordPieceToken {
                    id: self.unk_id,
                    token: self.unk_token.clone(),
                    byte_start: w_start,
                    byte_end: w_end,
                });
            } else {
                for st in sub_tokens {
                    if out.len() + 1 >= cap {
                        break 'outer;
                    }
                    out.push(st);
                }
            }
        }

        out.push(WordPieceToken {
            id: self.sep_id,
            token: "[SEP]".to_string(),
            byte_start: 0,
            byte_end: 0,
        });
        out
    }

    fn tokenize_unigram(
        &self,
        text: &str,
        max_tokens: usize,
        uni: &UnigramData,
    ) -> Vec<WordPieceToken> {
        let cap = max_tokens.max(2);
        let mut out = Vec::with_capacity(cap.min(128));
        out.push(WordPieceToken {
            id: self.cls_id,
            token: uni.bos_token.clone(),
            byte_start: 0,
            byte_end: 0,
        });

        let meta_len = uni.metaspace.len_utf8();
        let words = whitespace_split_with_offsets(text);
        'outer: for (raw_word, w_start, w_end) in words {
            if out.len() + 1 >= cap {
                break;
            }
            let normalized: String = if self.lowercase {
                raw_word.nfkc().flat_map(|c| c.to_lowercase()).collect()
            } else {
                raw_word.nfkc().collect()
            };
            if normalized.is_empty() {
                continue;
            }
            let norm_len = normalized.len();
            let mut piece_str = String::with_capacity(meta_len + norm_len);
            piece_str.push(uni.metaspace);
            piece_str.push_str(&normalized);

            let mut boundaries: Vec<usize> = piece_str.char_indices().map(|(i, _)| i).collect();
            boundaries.push(piece_str.len());
            let m = boundaries.len() - 1;

            let mut dp = vec![f64::NEG_INFINITY; m + 1];
            let mut back: Vec<(usize, u32, usize, usize)> = vec![(0, self.unk_id, 0, 0); m + 1];
            dp[0] = 0.0;

            for start_c in 0..m {
                if !dp[start_c].is_finite() {
                    continue;
                }
                let start_b = boundaries[start_c];
                let mut matched_any = false;
                for end_c in (start_c + 1)..=m {
                    let end_b = boundaries[end_c];
                    if end_b - start_b > uni.max_piece_bytes {
                        break;
                    }
                    let slice = &piece_str[start_b..end_b];
                    if let Some(&(id, score)) = uni.pieces.get(slice) {
                        let cand = dp[start_c] + score;
                        if cand > dp[end_c] {
                            dp[end_c] = cand;
                            back[end_c] = (start_c, id, start_b, end_b);
                        }
                        matched_any = true;
                    }
                }
                if !matched_any {
                    let end_b = boundaries[start_c + 1];
                    let cand = dp[start_c] - 100.0;
                    if cand > dp[start_c + 1] {
                        dp[start_c + 1] = cand;
                        back[start_c + 1] = (start_c, self.unk_id, start_b, end_b);
                    }
                }
            }

            let mut segs: Vec<(u32, usize, usize)> = Vec::new();
            let mut cur = m;
            while cur > 0 {
                let (prev_c, id, sb, eb) = back[cur];
                segs.push((id, sb, eb));
                if prev_c >= cur {
                    break;
                }
                cur = prev_c;
            }
            segs.reverse();

            for (id, p_start, p_end) in segs {
                if out.len() + 1 >= cap {
                    break 'outer;
                }
                let tok_str = if id == self.unk_id {
                    self.unk_token.clone()
                } else {
                    piece_str[p_start..p_end].to_string()
                };
                let norm_start = p_start.saturating_sub(meta_len);
                let norm_end = p_end.saturating_sub(meta_len);
                let (byte_start, byte_end) = if norm_end <= norm_start {
                    (w_start, w_start)
                } else {
                    map_subword_bytes(&raw_word, w_start, w_end, norm_start, norm_end, norm_len)
                };
                out.push(WordPieceToken {
                    id,
                    token: tok_str,
                    byte_start,
                    byte_end,
                });
            }
        }

        out.push(WordPieceToken {
            id: self.sep_id,
            token: uni.eos_token.clone(),
            byte_start: 0,
            byte_end: 0,
        });
        out
    }
}

fn extract_metaspace_char(parsed: &serde_json::Value) -> Option<char> {
    let pre = parsed.get("pre_tokenizer")?;
    if pre.get("type").and_then(serde_json::Value::as_str) == Some("Metaspace") {
        return pre
            .get("replacement")
            .and_then(serde_json::Value::as_str)
            .and_then(|s| s.chars().next());
    }
    for sub in pre
        .get("pretokenizers")
        .and_then(serde_json::Value::as_array)?
    {
        if sub.get("type").and_then(serde_json::Value::as_str) == Some("Metaspace") {
            return sub
                .get("replacement")
                .and_then(serde_json::Value::as_str)
                .and_then(|s| s.chars().next());
        }
    }
    None
}

fn whitespace_split_with_offsets(text: &str) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut cur_start: Option<usize> = None;
    for (idx, ch) in text.char_indices() {
        if ch.is_whitespace() || is_zero_width_or_ignorable(ch) {
            if let Some(s) = cur_start.take() {
                out.push((text[s..idx].to_string(), s, idx));
            }
        } else if cur_start.is_none() {
            cur_start = Some(idx);
        }
    }
    if let Some(s) = cur_start {
        out.push((text[s..].to_string(), s, text.len()));
    }
    out
}

fn map_subword_bytes(
    raw_word: &str,
    w_start: usize,
    w_end: usize,
    norm_start: usize,
    norm_end: usize,
    norm_len: usize,
) -> (usize, usize) {
    if raw_word.len() == norm_len
        && raw_word.is_char_boundary(norm_start)
        && raw_word.is_char_boundary(norm_end)
    {
        (w_start + norm_start, w_start + norm_end)
    } else {
        (w_start, w_end)
    }
}

#[inline]
fn is_cjk_or_hangul(ch: char) -> bool {
    matches!(
        ch as u32,
        0x4E00..=0x9FFF
            | 0x3400..=0x4DBF
            | 0xAC00..=0xD7AF
            | 0x1100..=0x11FF
            | 0x3130..=0x318F
            | 0x3040..=0x309F
            | 0x30A0..=0x30FF
    )
}

#[inline]
fn is_bert_punctuation(ch: char) -> bool {
    let cp = ch as u32;
    (33..=47).contains(&cp)
        || (58..=64).contains(&cp)
        || (91..=96).contains(&cp)
        || (123..=126).contains(&cp)
        || (!ch.is_alphanumeric() && !ch.is_whitespace())
}

fn basic_tokenize_with_offsets(text: &str) -> Vec<(String, usize, usize)> {
    let mut out = Vec::new();
    let mut cur_start: Option<usize> = None;

    for (idx, ch) in text.char_indices() {
        let end = idx + ch.len_utf8();
        if ch.is_whitespace() || is_zero_width_or_ignorable(ch) {
            if let Some(s) = cur_start.take() {
                out.push((text[s..idx].to_string(), s, idx));
            }
            continue;
        }
        if is_cjk_or_hangul(ch) || is_bert_punctuation(ch) {
            if let Some(s) = cur_start.take() {
                out.push((text[s..idx].to_string(), s, idx));
            }
            out.push((ch.to_string(), idx, end));
        } else if cur_start.is_none() {
            cur_start = Some(idx);
        }
    }
    if let Some(s) = cur_start {
        out.push((text[s..].to_string(), s, text.len()));
    }
    out
}

fn bio_tag_to_category(tag_body: &str) -> Option<PiiCategory> {
    match tag_body.trim().to_ascii_uppercase().as_str() {
        "PER" | "PERSON" | "PERSON_NAME" | "NAME" | "GIVENNAME" | "SURNAME" => {
            Some(PiiCategory::PersonName)
        }
        "ADDR" | "ADDRESS" | "LOC" | "LOCATION" | "BUILDINGNUM" | "CITY" | "STREET" | "ZIPCODE" => {
            Some(PiiCategory::Address)
        }
        "ACCT" | "ACCOUNT" | "BANK_ACCOUNT" | "BANK" => Some(PiiCategory::BankAccount),
        "ID" | "GOV_ID" | "GOVERNMENT_ID" | "PASSPORT" | "PASSPORTNUM" | "DRIVER_LICENSE"
        | "DRIVERLICENSENUM" | "IDCARDNUM" | "SOCIALNUM" | "TAXNUM" => {
            Some(PiiCategory::GovernmentId)
        }
        "RRN" | "KR_RRN" => Some(PiiCategory::KoreanRrn),
        "CARD" | "CREDIT_CARD" | "CREDITCARDNUMBER" => Some(PiiCategory::Card),
        "IBAN" => Some(PiiCategory::Iban),
        "PHONE" | "TEL" | "TELEPHONENUM" => Some(PiiCategory::Phone),
        "EMAIL" => Some(PiiCategory::Email),
        "OTP" | "AUTH_CODE" => Some(PiiCategory::AuthCode),
        "SECRET" | "SECRET_TOKEN" | "CREDENTIAL" | "PASSWORD" => Some(PiiCategory::SecretToken),
        _ => None,
    }
}

/// Decode BIO-tagged NER predictions aligned to `tokens` into merged UTF-8 byte [`PiiSpan`]s.
///
/// Supports `B-<TYPE>` / `I-<TYPE>` / `O` (plus bare `<TYPE>` tags). Special tokens with empty
/// byte ranges (`byte_start >= byte_end`, such as `[CLS]` and `[SEP]`) close any active span.
pub fn decode_bio_ner_spans<S: AsRef<str>>(
    tokens: &[WordPieceToken],
    labels: &[S],
) -> Vec<PiiSpan> {
    let mut out = Vec::new();
    let mut active: Option<(PiiCategory, usize, usize)> = None;

    let len = tokens.len().min(labels.len());
    for i in 0..len {
        let tok = &tokens[i];
        let lbl = labels[i].as_ref().trim();
        // Bare SentencePiece metaspace `'▁'` (zero-width whitespace prefix) must NOT close an active span.
        if tok.token == "▁" {
            continue;
        }
        if tok.byte_start >= tok.byte_end {
            if let Some((cat, s, e)) = active.take() {
                out.push(PiiSpan {
                    start: s,
                    end: e,
                    category: cat,
                    priority: 2,
                });
            }
            continue;
        }

        if lbl.is_empty() || lbl.eq_ignore_ascii_case("O") {
            if let Some((cat, s, e)) = active.take() {
                out.push(PiiSpan {
                    start: s,
                    end: e,
                    category: cat,
                    priority: 2,
                });
            }
            continue;
        }

        let (is_begin, body) =
            if let Some(rest) = lbl.strip_prefix("B-").or_else(|| lbl.strip_prefix("b-")) {
                (true, rest)
            } else if let Some(rest) = lbl.strip_prefix("I-").or_else(|| lbl.strip_prefix("i-")) {
                (false, rest)
            } else {
                (true, lbl)
            };

        let Some(cat) = bio_tag_to_category(body) else {
            if let Some((prev_cat, s, e)) = active.take() {
                out.push(PiiSpan {
                    start: s,
                    end: e,
                    category: prev_cat,
                    priority: 2,
                });
            }
            continue;
        };

        match active {
            Some((prev_cat, s, e))
                if prev_cat == cat
                    && ((!is_begin && tok.byte_start >= e) || tok.byte_start == e) =>
            {
                active = Some((prev_cat, s, tok.byte_end.max(e)));
            }
            Some((prev_cat, s, e)) => {
                out.push(PiiSpan {
                    start: s,
                    end: e,
                    category: prev_cat,
                    priority: 2,
                });
                active = Some((cat, tok.byte_start, tok.byte_end));
            }
            None => {
                active = Some((cat, tok.byte_start, tok.byte_end));
            }
        }
    }

    if let Some((cat, s, e)) = active {
        out.push(PiiSpan {
            start: s,
            end: e,
            category: cat,
            priority: 2,
        });
    }
    out
}

/// Standard 9-class CoNLL / WikiANN BIO tag vocabulary fallback.
pub const NER_BIO_LABELS: &[&str] = &[
    "O", "B-PER", "I-PER", "B-ORG", "I-ORG", "B-LOC", "I-LOC", "B-MISC", "I-MISC",
];

/// Exact 35-class `id2label` vocabulary for the pinned `onnx-community/multilang-pii-ner-ONNX`
/// XLM-RoBERTa model (`ner_pii.onnx` + `tokenizer.json`).
pub const MULTILANG_PII_NER_LABELS: &[&str] = &[
    "B-AGE",
    "B-BUILDINGNUM",
    "B-CITY",
    "B-CREDITCARDNUMBER",
    "B-DATE",
    "B-DRIVERLICENSENUM",
    "B-EMAIL",
    "B-GENDER",
    "B-GIVENNAME",
    "B-IDCARDNUM",
    "B-PASSPORTNUM",
    "B-SEX",
    "B-SOCIALNUM",
    "B-STREET",
    "B-SURNAME",
    "B-TAXNUM",
    "B-TELEPHONENUM",
    "B-TIME",
    "B-TITLE",
    "B-ZIPCODE",
    "I-BUILDINGNUM",
    "I-CITY",
    "I-DATE",
    "I-DRIVERLICENSENUM",
    "I-EMAIL",
    "I-GIVENNAME",
    "I-SOCIALNUM",
    "I-STREET",
    "I-SURNAME",
    "I-TAXNUM",
    "I-TELEPHONENUM",
    "I-TIME",
    "I-TITLE",
    "I-ZIPCODE",
    "O",
];

/// Select the matching BIO label table for an ONNX model's output logit dimensionality.
pub fn ner_labels_for_dim(num_labels: usize) -> &'static [&'static str] {
    if num_labels == MULTILANG_PII_NER_LABELS.len() {
        MULTILANG_PII_NER_LABELS
    } else {
        NER_BIO_LABELS
    }
}

/// Expand a subword-level `[start, end)` byte range to enclosing word boundaries
/// (stopping at whitespace or ASCII punctuation) and trim trailing Korean agglutinative
/// particles cleanly.
fn expand_ner_span_word_boundaries(text: &str, start: usize, end: usize) -> (usize, usize) {
    if start >= end
        || end > text.len()
        || !text.is_char_boundary(start)
        || !text.is_char_boundary(end)
    {
        return (start, end);
    }
    let is_word_char = |c: char| !c.is_whitespace() && !c.is_ascii_punctuation();

    let mut s = start;
    while s > 0 {
        let Some(prev) = text[..s].chars().next_back() else {
            break;
        };
        if is_word_char(prev) {
            s -= prev.len_utf8();
        } else {
            break;
        }
    }

    let mut e = end;
    while e < text.len() {
        let Some(next) = text[e..].chars().next() else {
            break;
        };
        if is_word_char(next) {
            e += next.len_utf8();
        } else {
            break;
        }
    }

    // Trim trailing Korean agglutinative particles so `"역삼동에서"` -> `"역삼동"` and
    // `"김철수님이"` -> `"김철수"`. Multi-char particles are always trimmed when preceded by a
    // >=2-char Hangul stem; single-char particles (`을/를/은/는/이/가`) are trimmed when the
    // trailing particle was pulled in by word-boundary expansion (`e > end`).
    let slice = &text[s..e];
    const MULTI_CHAR_PARTICLES: &[&str] = &["에서", "님이", "으로", "께서", "에게", "한테"];
    const SINGLE_CHAR_PARTICLES: &[&str] = &["을", "를", "은", "는", "이", "가"];
    let mut trimmed_end = e;
    let mut matched = false;
    for p in MULTI_CHAR_PARTICLES {
        if let Some(stem) = slice.strip_suffix(p) {
            if stem.chars().count() >= 2
                && stem.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c))
            {
                trimmed_end = s + stem.len();
                matched = true;
                break;
            }
        }
    }
    if !matched && e > end {
        for p in SINGLE_CHAR_PARTICLES {
            if let Some(stem) = slice.strip_suffix(p) {
                if stem.chars().count() >= 2
                    && s + stem.len() >= end
                    && stem.chars().any(|c| ('\u{AC00}'..='\u{D7A3}').contains(&c))
                {
                    trimmed_end = s + stem.len();
                    break;
                }
            }
        }
    }
    (s, trimmed_end)
}

/// Decode per-token ONNX classification logits (`[seq_len][num_labels]`) aligned with pre-computed
/// `tokens` into validated UTF-8 byte [`PiiSpan`]s using [`decode_bio_ner_spans`].
pub fn detect_ner_spans_from_tokens_and_logits(
    text: &str,
    tokens: &[WordPieceToken],
    logits: &[Vec<f32>],
    labels: &[&str],
) -> Vec<PiiSpan> {
    if text.trim().is_empty() || tokens.is_empty() || logits.is_empty() || labels.is_empty() {
        return Vec::new();
    }
    let o_idx = labels
        .iter()
        .position(|l| l.trim().eq_ignore_ascii_case("O"));
    let n = tokens.len().min(logits.len());
    let mut predicted: Vec<&str> = Vec::with_capacity(n);
    for row in logits.iter().take(n) {
        let mut max_val = f32::NEG_INFINITY;
        let mut best_non_o_idx: Option<usize> = None;
        let mut best_non_o_val = f32::NEG_INFINITY;
        for (idx, &score) in row.iter().enumerate() {
            if !score.is_finite() {
                continue;
            }
            if score > max_val {
                max_val = score;
            }
            if Some(idx) != o_idx && score > best_non_o_val {
                best_non_o_val = score;
                best_non_o_idx = Some(idx);
            }
        }
        let entity_prob = if max_val.is_finite() {
            let denom: f64 = row
                .iter()
                .filter(|v| v.is_finite())
                .map(|&v| f64::from(v - max_val).exp())
                .sum();
            let prob_o = o_idx
                .and_then(|idx| row.get(idx))
                .filter(|v| v.is_finite())
                .map(|&v| f64::from(v - max_val).exp() / denom)
                .unwrap_or(0.0);
            if denom > 0.0 { 1.0 - prob_o } else { 0.0 }
        } else {
            0.0
        };
        let label = if entity_prob >= 0.55 {
            best_non_o_idx
                .and_then(|idx| labels.get(idx).copied())
                .unwrap_or("O")
        } else {
            "O"
        };
        predicted.push(label);
    }
    let mut spans = decode_bio_ner_spans(&tokens[..n], &predicted);
    for s in &mut spans {
        let (ns, ne) = expand_ner_span_word_boundaries(text, s.start, s.end);
        s.start = ns;
        s.end = ne;
    }
    spans.retain(|s| {
        s.start < s.end
            && s.end <= text.len()
            && text.is_char_boundary(s.start)
            && text.is_char_boundary(s.end)
    });
    spans.sort_by_key(|s| (s.start, s.end));
    let mut merged: Vec<PiiSpan> = Vec::with_capacity(spans.len());
    for s in spans {
        if let Some(prev) = merged.last_mut() {
            let single_space_gap =
                s.start == prev.end + 1 && text.as_bytes().get(prev.end) == Some(&b' ');
            if prev.category == s.category && (s.start <= prev.end || single_space_gap) {
                prev.end = prev.end.max(s.end);
                continue;
            }
        }
        merged.push(s);
    }
    merged
}

/// Decode per-token ONNX classification logits (`[seq_len][num_labels]`) aligned with `tokenizer`
/// into validated UTF-8 byte [`PiiSpan`]s using [`decode_bio_ner_spans`].
pub fn detect_ner_spans_from_logits(
    text: &str,
    tokenizer: &WordPieceTokenizer,
    logits: &[Vec<f32>],
    labels: &[&str],
) -> Vec<PiiSpan> {
    if text.trim().is_empty() || logits.is_empty() || labels.is_empty() {
        return Vec::new();
    }
    let tokens = tokenizer.tokenize(text, logits.len().max(2));
    detect_ner_spans_from_tokens_and_logits(text, &tokens, logits, labels)
}

/// Load a [`WordPieceTokenizer`] from a `vocab.txt` / `ner_vocab.txt` / `tokenizer.json` file
/// or from a directory containing one of those files.
pub fn load_wordpiece_vocab_file(model_dir_or_file: &Path) -> Option<WordPieceTokenizer> {
    let load_vocab_lines = |path: &Path| -> Option<WordPieceTokenizer> {
        let raw = std::fs::read_to_string(path).ok()?;
        let has_cased = raw
            .lines()
            .any(|l| !l.starts_with('[') && l.chars().any(|c| c.is_ascii_uppercase()));
        let tok = WordPieceTokenizer::from_vocab_str(&raw, !has_cased);
        (tok.vocab_size() > 0).then_some(tok)
    };
    if model_dir_or_file.is_file() {
        let file_name = model_dir_or_file
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("");
        if file_name.eq_ignore_ascii_case("tokenizer.json") {
            let raw = std::fs::read_to_string(model_dir_or_file).ok()?;
            return WordPieceTokenizer::from_tokenizer_json_str(&raw);
        }
        return load_vocab_lines(model_dir_or_file);
    }
    for vocab_name in ["vocab.txt", "ner_vocab.txt"] {
        let path = model_dir_or_file.join(vocab_name);
        if path.is_file()
            && let Some(tok) = load_vocab_lines(&path)
        {
            return Some(tok);
        }
    }
    let tok_json = model_dir_or_file.join("tokenizer.json");
    if tok_json.is_file()
        && let Ok(raw) = std::fs::read_to_string(&tok_json)
        && let Some(tok) = WordPieceTokenizer::from_tokenizer_json_str(&raw)
    {
        return Some(tok);
    }
    None
}

/// Process-wide cache for parsed NER tokenizers (e.g. 17 MiB XLM-RoBERTa `tokenizer.json`),
/// keyed by `(canonical_path, byte_len, mtime)` so repeated `redact_text`/`observe` calls avoid
/// re-parsing 250k-entry vocabularies from disk.
#[cfg(feature = "onnx")]
fn cached_wordpiece_tokenizer(path: &Path) -> Option<std::sync::Arc<WordPieceTokenizer>> {
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};
    use std::time::SystemTime;

    type CacheEntry = (u64, Option<SystemTime>, Arc<WordPieceTokenizer>);
    static CACHE: OnceLock<Mutex<HashMap<PathBuf, CacheEntry>>> = OnceLock::new();

    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let meta = std::fs::metadata(&canonical).ok()?;
    let len = meta.len();
    let mtime = meta.modified().ok();

    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    if let Ok(guard) = cache.lock()
        && let Some((c_len, c_mtime, tok)) = guard.get(&canonical)
        && *c_len == len
        && *c_mtime == mtime
    {
        return Some(Arc::clone(tok));
    }

    let loaded = Arc::new(load_wordpiece_vocab_file(&canonical)?);
    if let Ok(mut guard) = cache.lock() {
        guard.insert(canonical, (len, mtime, Arc::clone(&loaded)));
    }
    Some(loaded)
}

#[cfg(feature = "onnx")]
fn passes_luhn(digits: &[u8]) -> bool {
    if !(13..=19).contains(&digits.len()) {
        return false;
    }
    let mut sum = 0u32;
    let mut dbl = false;
    for &d in digits.iter().rev() {
        let mut v = u32::from(d);
        if dbl {
            v *= 2;
            if v > 9 {
                v -= 9;
            }
        }
        sum += v;
        dbl = !dbl;
    }
    sum.is_multiple_of(10)
}

#[cfg(feature = "onnx")]
fn validate_neural_pii_span(text: &str, span: &PiiSpan) -> bool {
    let Some(slice) = text.get(span.start..span.end) else {
        return false;
    };
    let trimmed = slice.trim();
    if trimmed.is_empty() {
        return false;
    }
    match span.category {
        PiiCategory::Card => {
            let digits: Vec<u8> = trimmed
                .bytes()
                .filter(u8::is_ascii_digit)
                .map(|b| b - b'0')
                .collect();
            passes_luhn(&digits)
        }
        PiiCategory::Phone => trimmed.bytes().filter(u8::is_ascii_digit).count() >= 7,
        PiiCategory::Email => {
            matches!(trimmed.split_once('@'), Some((l, r)) if !l.is_empty() && r.contains('.'))
        }
        PiiCategory::PersonName => {
            trimmed.chars().count() >= 2 && !is_non_name_placeholder(trimmed)
        }
        PiiCategory::Address => trimmed.chars().count() >= 2,
        PiiCategory::GovernmentId => trimmed.chars().filter(|c| c.is_alphanumeric()).count() >= 5,
        _ => true,
    }
}

#[cfg(feature = "onnx")]
fn try_onnx_ner_spans(
    text: &str,
    model_path: &Path,
    tokenizer: &WordPieceTokenizer,
) -> Option<Vec<PiiSpan>> {
    if !model_path.is_file() || !agent_android_vision::ort_runtime_available() {
        return None;
    }
    let tokens = tokenizer.tokenize(text, 512);
    if tokens.len() <= 2 {
        return Some(Vec::new());
    }
    let input_ids: Vec<i64> = tokens.iter().map(|t| i64::from(t.id)).collect();
    let attention_mask = vec![1i64; input_ids.len()];
    let logits =
        agent_android_vision::run_ner_onnx_logits(model_path, &input_ids, &attention_mask).ok()?;
    let labels = logits
        .first()
        .map(|row| ner_labels_for_dim(row.len()))
        .unwrap_or(NER_BIO_LABELS);
    let mut spans = detect_ner_spans_from_tokens_and_logits(text, &tokens, &logits, labels);
    spans.retain(|sp| validate_neural_pii_span(text, sp));
    Some(spans)
}

/// Hybrid offline NER PII detector: always executes pure-Rust contextual NER, and augments with
/// ONNX token-classification (`ner_pii.onnx` + `tokenizer.json`/`vocab.txt`) when installed.
pub fn detect_ner_spans_hybrid(text: &str, model_dir: Option<&Path>) -> Vec<PiiSpan> {
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Vec::new();
    }
    let mut spans = detect_ner_spans(text);
    #[cfg(feature = "onnx")]
    {
        // Keep unit tests strictly isolated from any user-cached models in `~/.cache` unless a
        // test passes an explicit `model_dir` or opts in via `AGENT_ANDROID_TEST_LIVE_ONNX_NER=1`.
        let skip_user_cache_in_test = cfg!(test)
            && model_dir.is_none()
            && std::env::var_os("AGENT_ANDROID_TEST_LIVE_ONNX_NER").is_none();
        // Avoid running a 266 MiB transformer pass on trivial <4-char UI badges or pure symbols.
        let worth_neural_pass =
            trimmed.chars().count() >= 4 && trimmed.chars().any(char::is_alphanumeric);
        if !skip_user_cache_in_test && worth_neural_pass {
            let model_and_tok =
                agent_android_vision::ner_onnx_models_ready(model_dir).or_else(|| {
                    let dir = agent_android_vision::resolve_model_dir(model_dir);
                    let mp = dir.join(agent_android_vision::NER_ONNX_MODEL_FILENAME);
                    let nv = dir.join("ner_vocab.txt");
                    (mp.is_file() && nv.is_file()).then_some((mp, nv))
                });
            if let Some((model_path, tok_path)) = model_and_tok
                && let Some(tokenizer) = cached_wordpiece_tokenizer(&tok_path)
                && let Some(onnx_spans) = try_onnx_ner_spans(text, &model_path, &tokenizer)
            {
                for sp in onnx_spans {
                    let dup = spans.iter().any(|existing| {
                        existing.start == sp.start
                            && existing.end == sp.end
                            && existing.category == sp.category
                    });
                    if !dup {
                        spans.push(sp);
                    }
                }
            }
        }
    }
    #[cfg(not(feature = "onnx"))]
    let _ = model_dir;
    spans.sort_by_key(|s| (s.start, Reverse(s.end)));
    spans
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::privacy::{PseudonymStore, RedactionMode, redact_text};

    #[test]
    fn contextual_ner_detects_korean_and_english_names_addresses_accounts_and_ids() {
        let text = "수취인: 홍길동 | recipient: Alice Kim | 주소: 서울특별시 강남구 테헤란로 152 | 계좌: 신한 110-123-456789 | 면허: 11-12-345678-90 | 여권: M123A4567";
        let spans = detect_ner_spans(text);
        assert!(
            spans
                .iter()
                .any(|s| s.category == PiiCategory::PersonName && &text[s.start..s.end] == "홍길동"),
            "missing Korean person name in {spans:?}"
        );
        assert!(
            spans
                .iter()
                .any(|s| s.category == PiiCategory::PersonName
                    && &text[s.start..s.end] == "Alice Kim"),
            "missing English person name in {spans:?}"
        );
        assert!(
            spans.iter().any(|s| s.category == PiiCategory::Address
                && &text[s.start..s.end] == "서울특별시 강남구 테헤란로 152"),
            "missing Korean address in {spans:?}"
        );
        assert!(
            spans.iter().any(|s| s.category == PiiCategory::BankAccount
                && &text[s.start..s.end] == "110-123-456789"),
            "missing Korean bank account in {spans:?}"
        );
        assert!(
            spans.iter().any(|s| s.category == PiiCategory::GovernmentId
                && &text[s.start..s.end] == "11-12-345678-90"),
            "missing driver license in {spans:?}"
        );
        assert!(
            spans
                .iter()
                .any(|s| s.category == PiiCategory::GovernmentId
                    && &text[s.start..s.end] == "M123A4567"),
            "missing passport in {spans:?}"
        );

        let mut store = PseudonymStore::default();
        let (masked, changed) =
            redact_text(text, false, RedactionMode::Pseudonymized, Some(&mut store));
        assert!(changed);
        assert!(masked.contains("<PER#"));
        assert!(masked.contains("<ADDR#"));
        assert!(masked.contains("<ACCT#"));
        assert!(masked.contains("<ID#"));
        assert!(!masked.contains("홍길동"));
        assert!(!masked.contains("Alice Kim"));
        assert!(!masked.contains("테헤란로 152"));
        assert!(!masked.contains("110-123-456789"));
        assert!(!masked.contains("11-12-345678-90"));
        assert!(!masked.contains("M123A4567"));
        assert_eq!(store.substitute_strict(&masked).unwrap(), text);
    }

    #[test]
    fn contextual_ner_avoids_false_positives_on_generic_ui_labels() {
        let benign =
            "주문번호 4532015112830366 배송 조회 | 수취인: 입력하세요 | 서울 맛집 추천 10곳";
        let (red, changed) = redact_text(benign, false, RedactionMode::Irreversible, None);
        assert!(!changed, "unexpected redaction: {red}");
        assert_eq!(red, benign);
    }

    #[test]
    fn wordpiece_tokenizer_and_bio_span_decoder_merge_entities_cleanly() {
        let vocab = "[PAD]\n[UNK]\n[CLS]\n[SEP]\nalice\nkim\nlives\nin\nseoul\n##town\n";
        let tok = WordPieceTokenizer::from_vocab_str(vocab, true);
        let text = "Alice Kim lives in Seoultown";
        let tokens = tok.tokenize(text, 32);
        assert_eq!(tokens.first().unwrap().token, "[CLS]");
        assert_eq!(tokens.last().unwrap().token, "[SEP]");

        let token_strs: Vec<&str> = tokens.iter().map(|t| t.token.as_str()).collect();
        assert_eq!(
            token_strs,
            vec![
                "[CLS]", "alice", "kim", "lives", "in", "seoul", "##town", "[SEP]"
            ]
        );

        let labels = ["O", "B-PER", "I-PER", "O", "O", "B-ADDR", "I-ADDR", "O"];
        let spans = decode_bio_ner_spans(&tokens, &labels);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].category, PiiCategory::PersonName);
        assert_eq!(&text[spans[0].start..spans[0].end], "Alice Kim");
        assert_eq!(spans[1].category, PiiCategory::Address);
        assert_eq!(&text[spans[1].start..spans[1].end], "Seoultown");
    }

    #[test]
    fn onnx_logits_end_to_end_decode_and_hybrid_fallback_work_offline() {
        let vocab = "[PAD]\n[UNK]\n[CLS]\n[SEP]\nkim\nminsu\nvisited\nbusan\n";
        let tokenizer = WordPieceTokenizer::from_vocab_str(vocab, true);
        let text = "Kim Minsu visited Busan";
        let tokens = tokenizer.tokenize(text, 16);
        assert_eq!(tokens.len(), 6); // [CLS], kim, minsu, visited, busan, [SEP]

        // Build synthetic ONNX logits shaped [seq_len][NER_BIO_LABELS.len()].
        // NER_BIO_LABELS: 0=O, 1=B-PER, 2=I-PER, 3=B-ORG, 4=I-ORG, 5=B-LOC, 6=I-LOC, ...
        let num_labels = NER_BIO_LABELS.len();
        let make_row = |winner: usize| -> Vec<f32> {
            let mut row = vec![-5.0f32; num_labels];
            row[winner] = 9.5;
            row
        };
        let logits = vec![
            make_row(0), // [CLS] -> O
            make_row(1), // kim -> B-PER
            make_row(2), // minsu -> I-PER
            make_row(0), // visited -> O
            make_row(5), // busan -> B-LOC
            make_row(0), // [SEP] -> O
        ];

        let spans = detect_ner_spans_from_logits(text, &tokenizer, &logits, NER_BIO_LABELS);
        assert_eq!(spans.len(), 2);
        assert_eq!(spans[0].category, PiiCategory::PersonName);
        assert_eq!(&text[spans[0].start..spans[0].end], "Kim Minsu");
        assert_eq!(spans[1].category, PiiCategory::Address);
        assert_eq!(&text[spans[1].start..spans[1].end], "Busan");

        // Verify load_wordpiece_vocab_file supports both vocab.txt and tokenizer.json.
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("vocab.txt"), vocab).unwrap();
        let loaded_txt = load_wordpiece_vocab_file(tmp.path()).unwrap();
        assert_eq!(loaded_txt.vocab_size(), 8);

        let tmp_json = tempfile::tempdir().unwrap();
        std::fs::write(
            tmp_json.path().join("tokenizer.json"),
            r#"{"normalizer":{"lowercase":true},"model":{"vocab":{"[UNK]":1,"[CLS]":2,"[SEP]":3,"alice":4}}}"#,
        )
        .unwrap();
        let loaded_json = load_wordpiece_vocab_file(tmp_json.path()).unwrap();
        assert_eq!(loaded_json.vocab_size(), 4);

        // Hybrid runner still catches contextual PII offline without ONNX runtime/weights.
        let hybrid_text = "수취인: 홍길동 | 계좌: 신한 110-123-456789";
        let hybrid_spans = detect_ner_spans_hybrid(hybrid_text, Some(tmp.path()));
        assert!(
            hybrid_spans
                .iter()
                .any(|s| s.category == PiiCategory::PersonName)
        );
        assert!(
            hybrid_spans
                .iter()
                .any(|s| s.category == PiiCategory::BankAccount)
        );
    }

    #[test]
    fn xlm_roberta_unigram_tokenizer_json_and_35_class_multilang_pii_labels_work() {
        let unigram_json = r#"{
            "added_tokens": [
                {"id": 0, "content": "<s>"},
                {"id": 1, "content": "<pad>"},
                {"id": 2, "content": "</s>"},
                {"id": 3, "content": "<unk>"}
            ],
            "pre_tokenizer": {
                "type": "Sequence",
                "pretokenizers": [
                    {"type": "WhitespaceSplit"},
                    {"type": "Metaspace", "replacement": "▁", "prepend_scheme": "always", "split": true}
                ]
            },
            "model": {
                "type": "Unigram",
                "unk_id": 3,
                "vocab": [
                    ["<s>", 0.0],
                    ["<pad>", 0.0],
                    ["</s>", 0.0],
                    ["<unk>", 0.0],
                    ["▁", -3.9],
                    ["▁홍", -5.0],
                    ["길동", -4.5],
                    ["▁lives", -6.0],
                    ["▁in", -4.2],
                    ["▁Seoul", -5.5]
                ]
            }
        }"#;
        let tmp = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("tokenizer.json"), unigram_json).unwrap();
        let tok = load_wordpiece_vocab_file(tmp.path()).expect("unigram tokenizer.json must load");
        assert!(tok.is_unigram());
        assert_eq!(tok.vocab_size(), 10);

        let text = "홍길동 lives in Seoul";
        let tokens = tok.tokenize(text, 32);
        let tok_strs: Vec<&str> = tokens.iter().map(|t| t.token.as_str()).collect();
        assert_eq!(
            tok_strs,
            vec!["<s>", "▁홍", "길동", "▁lives", "▁in", "▁Seoul", "</s>"]
        );
        let tok_ids: Vec<u32> = tokens.iter().map(|t| t.id).collect();
        assert_eq!(tok_ids, vec![0, 5, 6, 7, 8, 9, 2]);
        assert_eq!(&text[tokens[1].byte_start..tokens[1].byte_end], "홍");
        assert_eq!(&text[tokens[2].byte_start..tokens[2].byte_end], "길동");
        assert_eq!(&text[tokens[5].byte_start..tokens[5].byte_end], "Seoul");

        // Build 35-class logits matching onnx-community/multilang-pii-ner-ONNX config.json:
        // 2=B-CITY, 8=B-GIVENNAME, 25=I-GIVENNAME, 34=O.
        let labels = ner_labels_for_dim(35);
        assert_eq!(labels.len(), 35);
        assert_eq!(labels[8], "B-GIVENNAME");
        assert_eq!(labels[25], "I-GIVENNAME");
        assert_eq!(labels[2], "B-CITY");
        assert_eq!(labels[34], "O");

        let make_row = |winner: usize| -> Vec<f32> {
            let mut row = vec![-4.0f32; 35];
            row[winner] = 8.0;
            row
        };
        let logits = vec![
            make_row(34), // <s> -> O
            make_row(8),  // ▁홍 -> B-GIVENNAME
            make_row(25), // 길동 -> I-GIVENNAME
            make_row(34), // ▁lives -> O
            make_row(34), // ▁in -> O
            make_row(2),  // ▁Seoul -> B-CITY
            make_row(34), // </s> -> O
        ];
        let spans = detect_ner_spans_from_logits(text, &tok, &logits, labels);
        assert_eq!(spans.len(), 2, "got spans: {spans:?}");
        assert_eq!(spans[0].category, PiiCategory::PersonName);
        assert_eq!(&text[spans[0].start..spans[0].end], "홍길동");
        assert_eq!(spans[1].category, PiiCategory::Address);
        assert_eq!(&text[spans[1].start..spans[1].end], "Seoul");
    }

    #[test]
    fn decode_bio_skips_bare_metaspace_without_closing_active_span() {
        let text = "Seoul";
        let tokens = vec![
            WordPieceToken {
                id: 10,
                token: "Se".into(),
                byte_start: 0,
                byte_end: 2,
            },
            WordPieceToken {
                id: 6,
                token: "▁".into(),
                byte_start: 2,
                byte_end: 2,
            },
            WordPieceToken {
                id: 11,
                token: "oul".into(),
                byte_start: 2,
                byte_end: 5,
            },
        ];
        let labels = ["B-CITY", "O", "I-CITY"];
        let spans = decode_bio_ner_spans(&tokens, &labels);
        assert_eq!(spans.len(), 1);
        assert_eq!(&text[spans[0].start..spans[0].end], "Seoul");
    }

    #[test]
    fn ner_logits_sum_non_o_prob_expand_word_boundaries_trim_korean_particles_and_merge_spaces() {
        // 1. Split probability between B-GIVENNAME and B-SURNAME (each < 0.55, combined non-O >= 0.55)
        //    plus adjacent same-category B-* merge across single ASCII space ("Michael Johnson",
        //    "742 Evergreen Terrace") and subword expansion ("Spring" -> "Springfield").
        let text = "Michael Johnson at 742 Evergreen Terrace in Springfield";
        let labels = MULTILANG_PII_NER_LABELS;
        let o_idx = labels.iter().position(|&l| l == "O").unwrap();
        let b_given = labels.iter().position(|&l| l == "B-GIVENNAME").unwrap();
        let b_surname = labels.iter().position(|&l| l == "B-SURNAME").unwrap();
        let b_bnum = labels.iter().position(|&l| l == "B-BUILDINGNUM").unwrap();
        let b_street = labels.iter().position(|&l| l == "B-STREET").unwrap();
        let i_street = labels.iter().position(|&l| l == "I-STREET").unwrap();
        let b_city = labels.iter().position(|&l| l == "B-CITY").unwrap();

        let make_row = |entries: &[(usize, f32)]| -> Vec<f32> {
            let mut row = vec![-10.0_f32; labels.len()];
            for &(idx, val) in entries {
                row[idx] = val;
            }
            row
        };

        let tokens = vec![
            WordPieceToken {
                id: 1,
                token: "Michael".into(),
                byte_start: 0,
                byte_end: 7,
            },
            WordPieceToken {
                id: 2,
                token: "Johnson".into(),
                byte_start: 8,
                byte_end: 15,
            },
            WordPieceToken {
                id: 3,
                token: "at".into(),
                byte_start: 16,
                byte_end: 18,
            },
            WordPieceToken {
                id: 4,
                token: "742".into(),
                byte_start: 19,
                byte_end: 22,
            },
            WordPieceToken {
                id: 5,
                token: "Evergreen".into(),
                byte_start: 23,
                byte_end: 32,
            },
            WordPieceToken {
                id: 6,
                token: "Terrace".into(),
                byte_start: 33,
                byte_end: 40,
            },
            WordPieceToken {
                id: 7,
                token: "in".into(),
                byte_start: 41,
                byte_end: 43,
            },
            WordPieceToken {
                id: 8,
                token: "Spring".into(),
                byte_start: 44,
                byte_end: 50,
            },
            WordPieceToken {
                id: 9,
                token: "field".into(),
                byte_start: 50,
                byte_end: 55,
            },
        ];
        // For "Michael", split logit between B-GIVENNAME (0.45) and B-SURNAME (0.40) vs O (0.0)
        // Individual probs are < 0.40 each, but 1 - P(O) > 0.75 >= 0.55!
        let logits = vec![
            make_row(&[(o_idx, 0.0), (b_given, 0.45), (b_surname, 0.40)]),
            make_row(&[(o_idx, 0.0), (b_surname, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
            make_row(&[(o_idx, 0.0), (b_bnum, 5.0)]),
            make_row(&[(o_idx, 0.0), (b_street, 5.0)]),
            make_row(&[(o_idx, 0.0), (i_street, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
            make_row(&[(o_idx, 0.0), (b_city, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
        ];
        let spans = detect_ner_spans_from_tokens_and_logits(text, &tokens, &logits, labels);
        let extracted: Vec<(PiiCategory, &str)> = spans
            .iter()
            .map(|s| (s.category, &text[s.start..s.end]))
            .collect();
        assert_eq!(
            extracted,
            vec![
                (PiiCategory::PersonName, "Michael Johnson"),
                (PiiCategory::Address, "742 Evergreen Terrace"),
                (PiiCategory::Address, "Springfield"),
            ]
        );

        // 2. Korean word-boundary expansion & particle trimming
        let ko = "김철수님이 강남구 역삼동에서";
        let k_s = ko.find("김철수").unwrap();
        let k_e = k_s + "김철수".len();
        let g_s = ko.find("강남").unwrap();
        let g_e = g_s + "강남".len();
        let y_s = ko.find("역삼동").unwrap();
        let y_e = y_s + "역삼동".len();
        let ko_tokens = vec![
            WordPieceToken {
                id: 1,
                token: "김철수".into(),
                byte_start: k_s,
                byte_end: k_e,
            },
            WordPieceToken {
                id: 2,
                token: "님이".into(),
                byte_start: k_e,
                byte_end: k_e + "님이".len(),
            },
            WordPieceToken {
                id: 3,
                token: "강남".into(),
                byte_start: g_s,
                byte_end: g_e,
            },
            WordPieceToken {
                id: 4,
                token: "구".into(),
                byte_start: g_e,
                byte_end: g_e + "구".len(),
            },
            WordPieceToken {
                id: 5,
                token: "역삼동".into(),
                byte_start: y_s,
                byte_end: y_e,
            },
            WordPieceToken {
                id: 6,
                token: "에서".into(),
                byte_start: y_e,
                byte_end: y_e + "에서".len(),
            },
        ];
        let ko_logits = vec![
            make_row(&[(o_idx, 0.0), (b_given, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
            make_row(&[(o_idx, 0.0), (b_city, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
            make_row(&[(o_idx, 0.0), (b_street, 5.0)]),
            make_row(&[(o_idx, 5.0)]),
        ];
        let ko_spans = detect_ner_spans_from_tokens_and_logits(ko, &ko_tokens, &ko_logits, labels);
        let ko_extracted: Vec<&str> = ko_spans.iter().map(|s| &ko[s.start..s.end]).collect();
        assert_eq!(ko_extracted, vec!["김철수", "강남구 역삼동"]);
    }

    /// Run real `ner_pii.onnx` + `tokenizer.json` inference against installed local models
    /// (`agent-android setup vision --download`). Ignored by default so CI stays 100% offline.
    #[test]
    #[ignore]
    #[cfg(feature = "onnx")]
    fn live_onnx_ner_pii_real_model_smoke() {
        let (model_path, tok_path) = agent_android_vision::ner_onnx_models_ready(None)
            .expect("install models via `agent-android setup vision --download`");
        assert!(
            agent_android_vision::ort_runtime_available(),
            "ONNX Runtime shared library unavailable"
        );
        let t_load = std::time::Instant::now();
        let tok = cached_wordpiece_tokenizer(&tok_path).expect("load tokenizer.json");
        let load_ms = t_load.elapsed().as_millis();
        assert!(tok.is_unigram());

        // Sentences WITHOUT explicit Korean/English context triggers (`수취인:`, `recipient:`) so
        // contextual regex alone finds NOTHING — only real neural `ner_pii.onnx` detects these!
        let cases = [
            "Please meet Michael Johnson at 742 Evergreen Terrace in Springfield tomorrow.",
            "김철수님이 어제 강남구 역삼동에서 커피를 샀습니다.",
            "Contact Sarah Connor via sarah.connor@example.org or 010-9876-5432.",
        ];
        for sample in cases {
            let t0 = std::time::Instant::now();
            let spans = try_onnx_ner_spans(sample, &model_path, &tok).expect("ONNX NER ran");
            let ms = t0.elapsed().as_millis();
            let summary: Vec<(PiiCategory, &str)> = spans
                .iter()
                .map(|s| (s.category, &sample[s.start..s.end]))
                .collect();
            println!("[ner_pii.onnx {ms}ms | tok_load={load_ms}ms] {sample:?} => {summary:?}");
            assert!(
                !spans.is_empty(),
                "expected real ner_pii.onnx to detect PII in {sample:?}"
            );
        }
    }
}
