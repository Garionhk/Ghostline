//! Checks the interface's files against each other.

#![allow(clippy::unwrap_used)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

fn ui(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("ui");
    fs::read_to_string(root.join(path)).unwrap()
}

fn catalog(locale: &str) -> BTreeMap<String, String> {
    serde_json::from_str(&ui(&format!("i18n/{locale}.json"))).unwrap()
}

fn placeholders(text: &str) -> BTreeSet<&str> {
    let parts = text.split('{').skip(1);
    parts.filter_map(|p| Some(p.split_once('}')?.0)).collect()
}

#[test]
fn translations_are_complete() {
    let english = catalog("en");
    for locale in ["zh-Hant", "zh-Hans"] {
        let other = catalog(locale);
        assert!(english.keys().eq(other.keys()), "{locale}");
        for (key, text) in &english {
            assert_eq!(placeholders(text), placeholders(&other[key]), "{key}");
        }
    }
}

#[test]
fn every_text_used_exists() {
    let english = catalog("en");
    for file in ["util", "dialogs", "chat", "main"] {
        let source = ui(&format!("js/{file}.js"));
        for call in source.split("t(\"").skip(1) {
            let key = call.split('"').next().unwrap();
            // Other functions ending in "t(" take event names and the like.
            if key.contains('.') {
                assert!(english.contains_key(key), "{file}: {key}");
            }
        }
    }
}

/// Errors are looked up by their sentence, which must not change unnoticed.
#[test]
fn core_errors_are_translated() {
    let english = catalog("en");
    let core = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../gl-core/src");
    let mut found = 0;
    for entry in fs::read_dir(core).unwrap() {
        let source = fs::read_to_string(entry.unwrap().path()).unwrap();
        for call in source.split("NotAllowed(").skip(1) {
            let Some(text) = call.trim_start().strip_prefix('"') else {
                continue;
            };
            let key = format!("err.{}", text.split('"').next().unwrap());
            assert!(english.contains_key(&key), "{key}");
            found += 1;
        }
    }
    assert!(found > 10);
}

/// Text from other people must never be parsed as HTML.
#[test]
fn no_html_is_built_from_text() {
    for file in ["util", "dialogs", "chat", "main"] {
        let source = ui(&format!("js/{file}.js"));
        for risky in [
            "innerHTML",
            "outerHTML",
            "insertAdjacentHTML",
            "document.write",
            "eval(",
        ] {
            assert!(!source.contains(risky), "{file}: {risky}");
        }
    }
}
