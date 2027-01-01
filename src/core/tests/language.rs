use super::*;

fn tag(text: &str) -> Language {
    text.parse().unwrap()
}

#[test]
fn a_tag_is_well_formed_and_written_one_way() {
    for (given, written) in [
        ("en", "en"),
        ("EL", "el"),
        ("pt-br", "pt-BR"),
        // RFC 5646 section 2.1.1's own.
        ("MN-cYRL-mn", "mn-Cyrl-MN"),
        ("en-ca-x-ca", "en-CA-x-ca"),
        ("AZ-LATN-X-LATN", "az-Latn-x-latn"),
        // Appendix A's: a region by its number, a variant, one that starts with a digit, an extended language.
        ("es-419", "es-419"),
        ("sl-rozaj-biske", "sl-rozaj-biske"),
        ("de-ch-1901", "de-CH-1901"),
        ("zh-cmn-hans-cn", "zh-cmn-Hans-CN"),
        ("en-us-u-islamcal", "en-US-u-islamcal"),
    ] {
        assert_eq!(tag(given).as_str(), written);
    }
    assert_eq!((tag("en"), tag("el")), (Language::ENGLISH, Language::GREEK));
    for malformed in [
        "",
        "e",
        "english-",
        "-en",
        "en--GB",
        "en_GB",
        "ελ",
        "en GB",
        "419",
        "de-419-DE",
        "a-DE",
        "en-x",
        "en-u-x-a",
        "x-whatever",
        "i-klingon",
        "en-abcdefghi",
        "en-a-aaaaaaaa-aaaaaaaa-aaaaaaaa-aaaaaaaa",
    ] {
        let refused = malformed.parse::<Language>();
        assert!(refused.unwrap_err().contains("language tag"), "{malformed}");
    }
}

#[test]
fn a_range_finds_what_it_is_cut_down_to() {
    let has = ["en", "el", "pt-BR", "zh-Hant"].map(tag);
    for (range, found) in [
        ("el", Some("el")),
        ("EL-cy", Some("el")),
        ("pt-br", Some("pt-BR")),
        // RFC 4647 section 3.4's pattern, the single character gone with the subtag after it.
        ("zh-Hant-CN-x-private1-private2", Some("zh-Hant")),
        ("en-x-a", Some("en")),
        // Never longer than it was asked.
        ("pt", None),
        ("zh", None),
        ("de", None),
        ("*", None),
        ("*-GR", None),
        ("", None),
        ("-", None),
    ] {
        assert_eq!(Language::lookup(range, &has), found.map(tag), "{range}");
    }
}

#[test]
fn a_header_s_ranges_are_taken_by_their_weight() {
    let has = ["en", "el"].map(tag);
    for (header, found) in [
        ("el-GR,el;q=0.9,en;q=0.8", Some("el")),
        ("da, en-gb;q=0.8, en;q=0.7", Some("en")),
        // By weight, not by place; by place where they weigh the same.
        ("en;q=0.5, el;q=0.501", Some("el")),
        ("el, en", Some("el")),
        ("en ; Q=0.1 , el;q=1.000", Some("el")),
        // `*` says nothing of which.
        ("*", None),
        ("*, el;q=0.1", Some("el")),
        // Not acceptable, though a range is cut down to it.
        ("el-GR, el;q=0, en;q=0.1", Some("en")),
        ("en;q=0, *", None),
        ("de", None),
        ("", None),
        (",,;,;q=1", None),
        // Weights that are none.
        ("el;q=2, en;q=0.1", Some("en")),
        ("el;q=0.1234, el;q=-1, el;q=1.1, el;w=1, el;q", None),
    ] {
        assert_eq!(Language::accepted(header, &has), found.map(tag), "{header}");
    }
}
