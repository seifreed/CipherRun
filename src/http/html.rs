//! Start-tag collection from an HTML page, as Mozilla HTTP Observatory's
//! `collectElements` does with htmlparser2: a streaming tokenizer (no tree
//! building, nothing executed or fetched) that returns the attributes of every
//! `<script>` and `<meta>` start tag, with lowercased names, decoded entity
//! references and the first of repeated attributes kept. The text of
//! `<script>`, `<style>`, `<xmp>`, `<title>` and `<textarea>` is raw, as in
//! htmlparser2, so tags written inside them are not collected.

use html5ever::tendril::StrTendril;
use html5ever::tokenizer::states::RawKind;
use html5ever::tokenizer::{
    BufferQueue, TagKind, Token, TokenSink, TokenSinkResult, Tokenizer, TokenizerOpts,
};
use std::cell::RefCell;
use std::collections::BTreeMap;

/// Attributes of one start tag (lowercase names).
pub type Attributes = BTreeMap<String, String>;

/// `<script>` and `<meta>` start tags of a page, in document order.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct PageTags {
    pub scripts: Vec<Attributes>,
    pub metas: Vec<Attributes>,
}

#[derive(Default)]
struct Collector {
    tags: RefCell<PageTags>,
}

impl TokenSink for Collector {
    type Handle = ();

    fn process_token(&self, token: Token, _line_number: u64) -> TokenSinkResult<()> {
        let Token::TagToken(tag) = token else {
            return TokenSinkResult::Continue;
        };
        if tag.kind != TagKind::StartTag {
            return TokenSinkResult::Continue;
        }
        let mut attributes = Attributes::new();
        for attribute in tag.attrs {
            let name = attribute.name.local.to_string();
            let value = attribute.value.to_string();
            attributes.entry(name).or_insert(value);
        }
        let mut tags = self.tags.borrow_mut();
        match &*tag.name {
            "script" => tags.scripts.push(attributes),
            "meta" => tags.metas.push(attributes),
            _ => {}
        }
        match &*tag.name {
            "script" => TokenSinkResult::RawData(RawKind::ScriptData),
            "style" | "xmp" => TokenSinkResult::RawData(RawKind::Rawtext),
            "title" | "textarea" => TokenSinkResult::RawData(RawKind::Rcdata),
            _ => TokenSinkResult::Continue,
        }
    }
}

/// Collect the `<script>` and `<meta>` start tags of `html`.
pub fn collect_tags(html: &str) -> PageTags {
    let tokenizer = Tokenizer::new(Collector::default(), TokenizerOpts::default());
    let input = BufferQueue::default();
    input.push_back(StrTendril::from_slice(html));
    // The sink never pauses the tokenizer for a script, so one feed reads it all.
    let _done = tokenizer.feed(&input);
    tokenizer.end();
    tokenizer.sink.tags.take()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> Attributes {
        pairs
            .iter()
            .map(|(k, v)| ((*k).to_string(), (*v).to_string()))
            .collect()
    }

    #[test]
    fn collects_script_and_meta_attributes_like_htmlparser2() {
        let tags = collect_tags(concat!(
            "<!doctype html><HTML><head>",
            "<META HTTP-EQUIV=\"Content-Security-Policy\" content=\"default-src &apos;self&apos;\">",
            "<meta name=referrer content=no-referrer>",
            "<!-- <script src=\"https://commented.example/a.js\"></script> -->",
            "<title><script src=x></title><style>a{} <script src=y></style>",
            "<textarea><meta name=referrer content=unsafe-url></textarea>",
            "<xmp><script src=z></xmp>",
            "<SCRIPT SRC=\"/a.js\" src=\"/b.js\" Integrity=\"sha384-x\"></SCRIPT>",
            "<script>var s = '<script src=w></scr' + 'ipt>';</script>",
            "</head><body><script src=//cdn.example/c.js>"
        ));
        assert_eq!(
            tags.metas,
            vec![
                attrs(&[
                    ("http-equiv", "Content-Security-Policy"),
                    ("content", "default-src 'self'")
                ]),
                attrs(&[("name", "referrer"), ("content", "no-referrer")]),
            ]
        );
        assert_eq!(
            tags.scripts,
            vec![
                attrs(&[("src", "/a.js"), ("integrity", "sha384-x")]),
                attrs(&[]),
                attrs(&[("src", "//cdn.example/c.js")]),
            ]
        );
    }

    #[test]
    fn empty_and_malformed_input_yield_no_tags() {
        assert_eq!(collect_tags(""), PageTags::default());
        assert_eq!(collect_tags("<<<\u{0}</script <meta"), PageTags::default());
    }
}
